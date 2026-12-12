"""Reddit "New ad" on /admin-dashboard: duplicate an ad group, create an image ad in an
ad group, and launch it (full admins, dashboard sign-in only).

Builds on src/api/reddit_ads_router.py: the same connection, ``adsedit`` scope check,
token handling (never answered, never logged), audit entries and refusal audits.

Reddit Ads API v3 (https://ads-api.reddit.com/api/v3/openapi.json):
  * GET  /ad_accounts/{id}/profiles                  the post author (a ``t2_`` profile)
  * POST /ad_accounts/{id}/ad_groups                 create an ad group (adsedit)
  * POST /profiles/{id}/structured_posts/jobs        make an IMAGE post (adsedit), then
    GET  /structured_posts/jobs/{job_id}             until SUCCESS gives its ``post_id``
  * POST /ad_accounts/{id}/ads                       create the ad from that post
  * PATCH /ads/{id}, /ad_groups/{id}                 ``configured_status`` ACTIVE
v3 takes images by URL only (``media: {"type": "URL", "url": ...}``; Reddit downloads
the file while making the post) and has no byte-upload endpoint. So an uploaded image
is held in Redis (memory, never on this server's disk) for at most IMAGE_TTL_SECONDS,
and it is reachable from outside only while Reddit fetches it: create mints a one-off
unguessable URL (/api/v1/reddit-ad-media/{token}, MEDIA_TTL_SECONDS) and deletes it as
soon as the post job ends; the image itself is deleted once the ad exists. The
upload is re-encoded with Pillow before it is kept (PNG without metadata, JPEG at
quality 92 with only the ICC profile), and those bytes are what Reddit gets and what
the audit's sha256 names.

What may be advertised is fixed here: the destination is https://agentavow.com with a
plain path and only utm_* and ``lead=safe|dnc`` query keys. Images are PNG or JPEG,
1200x628 or 1080x1080, at most 3 MB; headlines 1 to 300 characters; the call to action
one of Reddit's list. Everything is created PAUSED; "Launch" is a separate call, only
for ads this dashboard created (an ``ad_created`` audit entry) that are paused, and
it switches on a paused ad group only when that group's daily budget, and its
campaign's ad groups together, are within the per-day maximum. Create is capped at
CREATE_DEADLINE_SECONDS (nginx gives the route 120s).

Endpoints (under /api/v1):
  * GET  /admin/reddit-ads/new-ad                       limits, CTAs, post profiles
  * POST /admin/reddit-ads/images                       raw PNG/JPEG body -> image_id
  * POST /admin/reddit-ads/ad-groups/{id}/duplicate     {"name", "daily_budget_usd"}
  * POST /admin/reddit-ads/ads                          {"ad_group_id", "image_id", ...}
  * POST /admin/reddit-ads/ads/{ad_id}/launch           ad (and its paused group) ACTIVE
  * GET  /reddit-ad-media/{token}                       the image, for Reddit's fetch only
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import re
import secrets
from datetime import UTC, datetime
from decimal import Decimal
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from fastapi import APIRouter, Depends, HTTPException, Path, Request, Response
from PIL import Image
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from src import redis_client
from src.api import reddit_ads_router as base
from src.api.deps import require_admin_session
from src.api.rate_limit import rate_limit_reads, rate_limit_writes
from src.config import settings
from src.database import get_db
from src.models import Entity

router = APIRouter(prefix="/admin/reddit-ads", tags=["admin"])
media_router = APIRouter(tags=["admin"])

MAX_IMAGE_BYTES = 3 * 1024 * 1024  # Reddit's image ad limit
IMAGE_SIZES = ((1200, 628), (1080, 1080))
IMAGE_TYPES = {"image/png": "PNG", "image/jpeg": "JPEG"}
_MAGIC = {"PNG": b"\x89PNG\r\n\x1a\n", "JPEG": b"\xff\xd8\xff"}
HEADLINE_MAX = 300  # Reddit's headline limit
NAME_MIN, NAME_MAX = 3, 200
IMAGE_TTL_SECONDS = 30 * 60
MEDIA_TTL_SECONDS = 5 * 60
# Reddit's call_to_action enum (components_enums_call_to_action).
CALLS_TO_ACTION = (
    "Apply Now", "Contact Us", "Download", "Get a Quote", "Get Showtimes", "Install",
    "Learn More", "Order Now", "Play Now", "Pre-order Now", "See Menu", "Shop Now",
    "Sign Up", "View More", "Watch Now", "Book Now", "Buy Tickets", "Get Directions",
    "Listen Now", "Read More", "Subscribe", "Visit Store", "Donate Now", "Remind Me",
)
AD_HOST = "agentavow.com"
LEAD_VALUES = ("safe", "dnc")
URL_MAX = 500
# How long create waits for Reddit's post job (tests set the interval to 0), and the
# cap on the whole create call: below nginx's 120s for this route, so a slow Reddit
# answers 504 from here, never a cut connection.
POLL_INTERVAL_SECONDS = 2.0
POLL_TRIES = 15
CREATE_DEADLINE_SECONDS = 100.0

_IMAGE_KEY = "ag:reddit_ads:image:"
_MEDIA_KEY = "ag:reddit_ads:media:"
_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{20,64}$"
_PATH_RE = re.compile(r"^/[A-Za-z0-9/._~-]{0,200}$")
_UTM_KEY_RE = re.compile(r"^utm_[a-z0-9_]{1,30}$")
_QUERY_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,100}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# Ad group fields a duplicate copies (targeting includes the placement). Name, status,
# budget and dates are set here, not copied.
_COPIED_FIELDS = (
    "campaign_id", "bid_strategy", "bid_type", "bid_value", "optimization_goal",
    "optimization_strategy_type", "targeting", "schedule", "view_through_conversion_type",
    "conversion_pixel_id", "saved_audience_id", "app_id", "product_set_id",
    "shopping_type", "shopping_targeting", "skadnetwork_metadata",
)


def _id_param():
    """A Reddit id path parameter (a new Path per route: FastAPI keeps state on it)."""
    return Path(..., pattern=base._ID_PATTERN, max_length=64)


# --- validation ----------------------------------------------------------------------


def validate_destination_url(value: str) -> str:
    """The destination as sent to Reddit: https://agentavow.com, a plain path, and only
    utm_* and lead=safe|dnc query keys (each once). Anything else answers 422."""
    def bad(why: str) -> HTTPException:
        return HTTPException(status_code=422, detail=f"The destination URL {why}. It "
                             "must be https://agentavow.com/… with only utm_* and "
                             "lead=safe|dnc in the query.")

    if not isinstance(value, str) or not value or len(value) > URL_MAX:
        raise bad(f"must be 1 to {URL_MAX} characters")
    if _CONTROL_RE.search(value) or any(c in value for c in " \\%"):
        raise bad("has characters that are not allowed")
    try:
        parts = urlsplit(value)
        netloc_ok = parts.netloc == AD_HOST and parts.port is None
    except ValueError:  # e.g. an unbalanced "[" or a bad port
        raise bad("could not be read")
    if parts.scheme != "https":
        raise bad("must use https")
    if not netloc_ok:  # no userinfo, no port, no other host
        raise bad(f"must be on {AD_HOST}")
    if parts.fragment or value.endswith("#"):
        raise bad("may not have a fragment")
    path = parts.path or "/"
    if not _PATH_RE.match(path) or "//" in path or "/../" in f"{path}/" \
            or "/./" in f"{path}/":
        raise bad("has a path that is not allowed")
    pairs = parse_qsl(parts.query, keep_blank_values=True, strict_parsing=False) \
        if parts.query else []
    if parts.query and "&".join(f"{k}={v}" for k, v in pairs) != parts.query:
        raise bad("has a query that is not plain key=value pairs")
    seen: set[str] = set()
    for key, val in pairs:
        if key in seen:
            raise bad(f"repeats the query key {key[:30]}")
        seen.add(key)
        if key == "lead":
            if val not in LEAD_VALUES:
                raise bad("has a lead value other than safe or dnc")
        elif not _UTM_KEY_RE.match(key):
            raise bad(f"has the query key {key[:30]}")
        elif not _QUERY_VALUE_RE.match(val):
            raise bad(f"has an unusable {key} value")
    return urlunsplit(("https", AD_HOST, path, urlencode(pairs), ""))


def validate_headline(value: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > HEADLINE_MAX:
        raise HTTPException(status_code=422, detail=f"The headline must be 1 to "
                            f"{HEADLINE_MAX} characters.")
    if _CONTROL_RE.search(text):
        raise HTTPException(status_code=422, detail="The headline must be one line of "
                            "plain text.")
    return text


def validate_name(value: str, what: str) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not NAME_MIN <= len(text) <= NAME_MAX or _CONTROL_RE.search(text):
        raise HTTPException(status_code=422, detail=f"The {what} name must be "
                            f"{NAME_MIN} to {NAME_MAX} characters on one line.")
    return text


def validate_cta(value: str) -> str:
    if value not in CALLS_TO_ACTION:
        raise HTTPException(status_code=422, detail="Pick a call to action from "
                            "Reddit's list.")
    return value


def inspect_image(data: bytes, content_type: str) -> tuple[dict, bytes]:
    """Check an uploaded image and re-encode it: the metadata and the bytes that are
    kept, sent to Reddit and hashed. PNG is written fresh with no metadata chunks;
    JPEG at quality 92 keeping only the ICC colour profile (EXIF, GPS, comments and
    anything appended after the image are dropped). 413/415/422 when it is not a PNG
    or JPEG of an allowed size, or can't be read."""
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="The image is over 3 MB.")
    if not data:
        raise HTTPException(status_code=422, detail="The image is empty.")
    fmt = IMAGE_TYPES.get(content_type)
    if fmt is None:
        raise HTTPException(status_code=415, detail="Upload a PNG or JPEG image.")
    if not data.startswith(_MAGIC[fmt]):
        raise HTTPException(status_code=422, detail=f"The file is not a {fmt} image.")
    unreadable = HTTPException(status_code=422, detail="The image could not be read.")
    try:
        with Image.open(io.BytesIO(data)) as probe:
            found, size = probe.format, probe.size
            probe.verify()
    except Exception:  # Pillow raises many types on hostile input
        raise unreadable
    if found != fmt:
        raise HTTPException(status_code=422, detail=f"The file is not a {fmt} image.")
    if size not in IMAGE_SIZES:
        raise HTTPException(status_code=422, detail=f"The image is {size[0]}x{size[1]}; "
                            "it must be 1200x628 or 1080x1080.")
    try:
        with Image.open(io.BytesIO(data)) as img:  # verify() leaves it unusable
            img.load()
            out = io.BytesIO()
            # A copy with an emptied info dict: Pillow writes some info entries
            # (comments, text) back out on save unless they are gone.
            if fmt == "PNG":
                keep = img.copy() if img.mode in ("RGB", "RGBA", "L", "LA", "P") \
                    else img.convert("RGBA")
                transparency = img.info.get("transparency")
                keep.info = {}
                extra = {} if transparency is None else {"transparency": transparency}
                keep.save(out, format="PNG", optimize=True, **extra)
            else:
                icc = img.info.get("icc_profile")
                rgb = img.copy() if img.mode in ("RGB", "L") else img.convert("RGB")
                rgb.info = {}
                extra = {"icc_profile": icc} if icc else {}
                rgb.save(out, format="JPEG", quality=92, **extra)
        clean = out.getvalue()
    except Exception:
        raise unreadable
    if len(clean) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="The image is over 3 MB once "
                            "re-encoded; export it smaller.")
    return ({"content_type": content_type, "width": size[0], "height": size[1],
             "bytes": len(clean), "sha256": hashlib.sha256(clean).hexdigest()}, clean)


def _media_url(token: str) -> str:
    root = settings.base_url.rstrip("/")
    if urlsplit(root).scheme != "https":
        raise HTTPException(status_code=409, detail="Reddit fetches the image from this "
                            "site, so creating ads needs BASE_URL to be the public https "
                            "address.")
    return f"{root}{settings.api_v1_prefix}/reddit-ad-media/{token}"


# --- the held image ------------------------------------------------------------------


async def _load_image(image_id: str, admin: Entity) -> tuple[dict, bytes]:
    raw = await redis_client.get_redis().get(_IMAGE_KEY + image_id)
    try:
        held = json.loads(raw) if raw else None
    except ValueError:
        held = None
    if not isinstance(held, dict) or held.get("admin") != str(admin.id):
        raise HTTPException(status_code=404, detail="That image is gone (images are kept "
                            "30 minutes). Upload it again.")
    return held["meta"], base64.b64decode(held["data"])


@router.get("/new-ad", dependencies=[Depends(rate_limit_reads)])
async def new_ad_options(
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """What the New ad form needs: the limits, Reddit's calls to action and the
    profiles the ad's post can be made as."""
    async with base._Open(db, edit=False) as api:
        profiles = await api.list("profiles")
    await db.commit()
    return {
        "profiles": [{"id": str(p.get("id") or ""), "name": str(p.get("name") or "")[:100]}
                     for p in profiles if str(p.get("id") or "").startswith("t2_")],
        "calls_to_action": list(CALLS_TO_ACTION),
        "headline_max": HEADLINE_MAX,
        "image_max_bytes": MAX_IMAGE_BYTES,
        "image_sizes": [f"{w}x{h}" for w, h in IMAGE_SIZES],
        "destination_host": AD_HOST,
        "lead_values": list(LEAD_VALUES),
        "daily_budget_min_usd": base.DAILY_BUDGET_FLOOR_USD,
        "daily_budget_max_usd": base.max_daily_budget_usd(),
    }


@router.post("/images", dependencies=[Depends(rate_limit_writes)],
             openapi_extra={"requestBody": {"required": True, "content": {
                 "image/png": {"schema": {"type": "string", "format": "binary"}},
                 "image/jpeg": {"schema": {"type": "string", "format": "binary"}}}}})
async def upload_image(
    request: Request,
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Hold an ad image (the raw PNG or JPEG bytes as the body, at most 3 MB) for 30
    minutes, for one New ad. Read in pieces and refused past the limit, then
    re-encoded without metadata; kept in Redis only, never written to disk. A refused
    upload is audited (type and size, never the bytes)."""
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    received = {"n": 0}

    async def run() -> dict:
        if content_type not in IMAGE_TYPES:
            raise HTTPException(status_code=415, detail="Upload a PNG or JPEG image.")
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_IMAGE_BYTES:
            received["n"] = int(declared)
            raise HTTPException(status_code=413, detail="The image is over 3 MB.")
        buf = bytearray()
        async for chunk in request.stream():
            buf.extend(chunk)
            received["n"] = len(buf)
            if len(buf) > MAX_IMAGE_BYTES:
                raise HTTPException(status_code=413, detail="The image is over 3 MB.")
        meta, data = inspect_image(bytes(buf), content_type)
        image_id = secrets.token_urlsafe(24)
        await redis_client.get_redis().set(
            _IMAGE_KEY + image_id,
            json.dumps({"admin": str(current_entity.id), "meta": meta,
                        "data": base64.b64encode(data).decode()}),
            ex=IMAGE_TTL_SECONDS)
        return {"image_id": image_id, "expires_in_seconds": IMAGE_TTL_SECONDS, **meta}

    try:
        return await run()
    except HTTPException as exc:
        await base._audit_refusal(db, current_entity, "image_upload", {
            "content_type": content_type[:60], "bytes_received": received["n"]}, exc)
        raise


@media_router.get("/reddit-ad-media/{token}", dependencies=[Depends(rate_limit_reads)],
                  response_class=Response, responses={200: {"content": {
                      "image/png": {}, "image/jpeg": {}}}})
async def reddit_ad_media(token: str = Path(..., pattern=_TOKEN_PATTERN)) -> Response:
    """The image of an ad being created, for Reddit's download only: the token is
    random, lives at most 5 minutes and is deleted when Reddit's post job ends."""
    r = redis_client.get_redis()
    image_id = await r.get(_MEDIA_KEY + token)
    raw = await r.get(_IMAGE_KEY + image_id) if image_id else None
    try:
        held = json.loads(raw) if raw else None
    except ValueError:
        held = None
    if not isinstance(held, dict):
        raise HTTPException(status_code=404, detail="Not found.")
    return Response(content=base64.b64decode(held["data"]),
                    media_type=held["meta"]["content_type"],
                    headers={"Cache-Control": "no-store",
                             "Content-Security-Policy": "default-src 'none'; sandbox",
                             "X-Content-Type-Options": "nosniff",
                             "Content-Disposition": "inline"})


# --- duplicate an ad group -----------------------------------------------------------


class DuplicateAdGroupIn(BaseModel):
    name: str = Field(..., max_length=500, description="The new ad group's name.")
    daily_budget_usd: float | None = Field(
        None, description="US dollars per day, $5 to the server's maximum. Leave out "
                          "for an ad group whose campaign holds the budget.")


def _future(value: object) -> str | None:
    """An ISO time kept only when it is still ahead; a past one is dropped."""
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return value if when > datetime.now(UTC) else None


@router.post("/ad-groups/{ad_group_id}/duplicate", dependencies=[Depends(rate_limit_writes)])
async def duplicate_ad_group(
    body: DuplicateAdGroupIn,
    ad_group_id: str = _id_param(),
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """A new ad group in the same campaign with the source's targeting (placement
    included), bidding and schedule, a new name and daily budget, created PAUSED."""

    async def run() -> dict:
        name = validate_name(body.name, "ad group")
        async with base._Open(db, edit=True) as api:
            src = await api.get("ad_groups", ad_group_id)
            if str(src.get("type") or "MANUAL") != "MANUAL":
                raise HTTPException(status_code=409, detail="Reddit Max ad groups can't "
                                    "be duplicated here; use Reddit Ads Manager.")
            if not base._live(src):
                raise HTTPException(status_code=409, detail="That ad group is archived.")
            campaign_id = str(src.get("campaign_id") or "")
            if not base.reddit.valid_account_id(campaign_id):
                raise HTTPException(status_code=502, detail="Reddit answered an unusable "
                                    "id.")
            data = {k: src[k] for k in _COPIED_FIELDS if src.get(k) is not None}
            data.update(name=name, configured_status="PAUSED", type="MANUAL")
            usd: Decimal | None = None
            if src.get("is_campaign_budget_optimization"):
                if body.daily_budget_usd is not None:
                    raise HTTPException(status_code=422, detail="This campaign holds the "
                                        "budget; leave the ad group's daily budget out.")
                data.update(goal_type=src.get("goal_type"), goal_value=None)
            else:
                if body.daily_budget_usd is None:
                    raise HTTPException(status_code=422, detail="Set the new ad group's "
                                        "daily budget.")
                usd = base._daily_budget(body.daily_budget_usd)
                await base._ad_group_total_check(
                    api, {"campaign_id": campaign_id, "id": ""}, usd)
                data.update(goal_type="DAILY_SPEND", goal_value=base._to_micros(usd))
            start, end = _future(src.get("start_time")), _future(src.get("end_time"))
            if end:
                data["end_time"] = end
                data["start_time"] = start or datetime.now(UTC).isoformat(
                    timespec="seconds").replace("+00:00", "Z")
            elif start:
                data["start_time"] = start
            created = await api.post(
                f"/ad_accounts/{quote(api.account_id, safe='')}/ad_groups", data)
            new_id = str(created.get("id") or "")
            if not base.reddit.valid_account_id(new_id):
                raise HTTPException(status_code=502, detail="Reddit answered an unusable "
                                    "id.")
            details = {"source_ad_group_id": ad_group_id, "id": new_id, "name": name,
                       "campaign_id": campaign_id,
                       "daily_budget_usd": float(usd) if usd is not None else None,
                       "configured_status": str(created.get("configured_status")
                                                or "PAUSED"),
                       "copied": sorted(k for k in data if k in _COPIED_FIELDS)}
            await base._audit(db, current_entity, "ad_group_duplicated", details)
            return {"created": True, "id": new_id, "name": name,
                    "campaign_id": campaign_id,
                    "configured_status": details["configured_status"],
                    "daily_budget_usd": details["daily_budget_usd"]}

    return await base._audited(db, current_entity, "ad_group_duplicate", {
        "source_ad_group_id": ad_group_id, "requested": {
            "name": str(body.name)[:200],
            "daily_budget_usd": None if body.daily_budget_usd is None
            else base._requested(body.daily_budget_usd)}}, run)


# --- create an ad --------------------------------------------------------------------


class CreateAdIn(BaseModel):
    ad_group_id: str = Field(..., pattern=base._ID_PATTERN, max_length=64)
    image_id: str = Field(..., pattern=_TOKEN_PATTERN, description="From POST /images.")
    headline: str = Field(..., max_length=2000)
    call_to_action: str = Field(..., max_length=40)
    destination_url: str = Field(..., max_length=2000)
    name: str | None = Field(None, max_length=500, description="The ad's name; the "
                             "headline when left out.")
    profile_id: str | None = Field(None, pattern=r"^t2_[A-Za-z0-9_]{1,60}$",
                                   description="The post author; needed only when the "
                                   "ad account has several profiles.")


async def _make_post(api: base._Reddit, profile_id: str, image_id: str, headline: str,
                     cta: str, url: str) -> str:
    """Reddit's IMAGE post for the ad; its post id. The image is reachable from outside
    only between the job's start and end."""
    r = redis_client.get_redis()
    token = secrets.token_urlsafe(32)
    media_url = _media_url(token)
    await r.set(_MEDIA_KEY + token, image_id, ex=MEDIA_TTL_SECONDS)
    try:
        job = await api.post(
            f"/profiles/{quote(profile_id, safe='')}/structured_posts/jobs",
            {"allow_comments": False, "creative": {
                "type": "IMAGE", "headline": headline,
                "image": {"media": {"type": "URL", "url": media_url}},
                "destination": {"type": "URL", "url": url, "call_to_action": cta}}})
        job_id = str(job.get("id") or "")
        if not base.reddit.valid_account_id(job_id):
            raise HTTPException(status_code=502, detail="Reddit answered an unusable id.")
        for _ in range(POLL_TRIES):
            status = str(job.get("status") or "")
            if status == "SUCCESS":
                post_id = str(job.get("post_id") or "")
                if not re.match(r"^t3_[A-Za-z0-9_]{1,60}$", post_id):
                    raise HTTPException(status_code=502, detail="Reddit answered an "
                                        "unusable post id.")
                return post_id
            if status == "CLIENT_ERROR":
                raise HTTPException(status_code=422, detail="Reddit could not make the "
                                    "post from this image and headline. Check them "
                                    "against Reddit's ad specs.")
            if status == "SERVER_ERROR":
                raise HTTPException(status_code=502, detail="Reddit failed to make the "
                                    "post; try again in a minute.")
            await asyncio.sleep(POLL_INTERVAL_SECONDS)
            job = await api.get_path(f"/structured_posts/jobs/{quote(job_id, safe='')}")
        raise HTTPException(status_code=504, detail="Reddit is still making the post. "
                            "Check Reddit Ads Manager before trying again.")
    finally:
        await r.delete(_MEDIA_KEY + token)


async def _pick_profile(api: base._Reddit, wanted: str | None) -> str:
    ids = [str(p.get("id") or "") for p in await api.list("profiles")]
    ids = [i for i in ids if i.startswith("t2_")]
    if wanted:
        if wanted not in ids:
            raise HTTPException(status_code=422, detail="That profile is not one of the "
                                "ad account's.")
        return wanted
    if not ids:
        raise HTTPException(status_code=409, detail="The ad account has no profile to "
                            "post the ad as.")
    if len(ids) > 1:
        raise HTTPException(status_code=422, detail="Pick the profile to post as.")
    return ids[0]


@router.post("/ads", dependencies=[Depends(rate_limit_writes)])
async def create_ad(
    body: CreateAdIn,
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """An image ad in an ad group, created PAUSED: Reddit makes the post from the held
    image, headline, call to action and destination, then the ad. Launch it with
    POST /ads/{ad_id}/launch."""
    requested = {"ad_group_id": body.ad_group_id, "headline": str(body.headline)[:300],
                 "call_to_action": str(body.call_to_action)[:40],
                 "destination_url": str(body.destination_url)[:URL_MAX],
                 "name": None if body.name is None else str(body.name)[:200]}

    async def run() -> dict:
        try:
            async with asyncio.timeout(CREATE_DEADLINE_SECONDS):
                return await work()
        except TimeoutError:
            raise HTTPException(status_code=504, detail="Reddit took too long. Check "
                                "Reddit Ads Manager before trying again; the image is "
                                "kept for 30 minutes.")

    async def work() -> dict:
        headline = validate_headline(body.headline)
        cta = validate_cta(body.call_to_action)
        url = validate_destination_url(body.destination_url)
        name = validate_name(body.name if body.name is not None else headline[:NAME_MAX],
                             "ad")
        meta, _data = await _load_image(body.image_id, current_entity)
        requested["image"] = meta
        async with base._Open(db, edit=True) as api:
            group = await api.get("ad_groups", body.ad_group_id)
            if not base._live(group):
                raise HTTPException(status_code=409, detail="That ad group is archived.")
            if str(group.get("type") or "MANUAL") != "MANUAL":
                raise HTTPException(status_code=409, detail="Reddit Max ad groups take "
                                    "ads from Reddit Ads Manager.")
            profile_id = await _pick_profile(api, body.profile_id)
            post_id = await _make_post(api, profile_id, body.image_id, headline, cta, url)
            ad = await api.post(f"/ad_accounts/{quote(api.account_id, safe='')}/ads", {
                "ad_group_id": body.ad_group_id, "name": name,
                "configured_status": "PAUSED", "post_id": post_id, "click_url": url})
            ad_id = str(ad.get("id") or "")
            if not base.reddit.valid_account_id(ad_id):
                raise HTTPException(status_code=502, detail="Reddit answered an unusable "
                                    "id.")
            await redis_client.get_redis().delete(_IMAGE_KEY + body.image_id)
            status = str(ad.get("configured_status") or "PAUSED")
            details = {"id": ad_id, "name": name, "ad_group_id": body.ad_group_id,
                       "campaign_id": str(group.get("campaign_id") or ""),
                       "profile_id": profile_id, "post_id": post_id,
                       "headline": headline, "call_to_action": cta,
                       "destination_url": url, "image": meta,
                       "configured_status": status}
            await base._audit(db, current_entity, "ad_created", details)
            return {"created": True, "id": ad_id, "name": name, "post_id": post_id,
                    "ad_group_id": body.ad_group_id, "configured_status": status,
                    "destination_url": url, "image_sha256": meta["sha256"]}

    return await base._audited(db, current_entity, "ad_create", requested, run)


# --- launch --------------------------------------------------------------------------


async def _check_group_budget(api: base._Reddit, group: dict) -> None:
    """Before a paused ad group is switched on: its daily budget (or, budget-optimized,
    its campaign's) is within the per-day maximum, and the campaign's ad groups
    together stay within it with this one counted. Anything that can't be checked
    (a lifetime budget, an unreadable value) refuses."""
    top = base.max_daily_budget_usd()
    cannot = HTTPException(status_code=409, detail="This ad group's daily budget can't "
                           "be checked here (a lifetime or unreadable budget); launch it "
                           "in Reddit Ads Manager.")
    if group.get("is_campaign_budget_optimization"):
        campaign_id = str(group.get("campaign_id") or "")
        if not base.reddit.valid_account_id(campaign_id):
            raise cannot
        camp = await api.get("campaigns", campaign_id)
        if str(camp.get("goal_type") or "") != "DAILY_SPEND" \
                or camp.get("goal_value") is None:
            raise cannot
        try:
            usd = base.reddit.micros_to_usd(camp.get("goal_value"))
        except ValueError:
            raise cannot
        if usd > top:
            raise HTTPException(status_code=409, detail=f"The campaign's daily budget "
                                f"(${usd:,.2f}) is above the ${top} a day limit.")
        return
    if str(group.get("goal_type") or "") != "DAILY_SPEND" or group.get("goal_value") is None:
        raise cannot
    try:
        usd = base.reddit.micros_to_usd(group.get("goal_value"))
    except ValueError:
        raise cannot
    if usd > top:
        raise HTTPException(status_code=409, detail=f"This ad group's daily budget "
                            f"(${usd:,.2f}) is above the ${top} a day limit.")
    await base._ad_group_total_check(api, group, usd)


@router.post("/ads/{ad_id}/launch", dependencies=[Depends(rate_limit_writes)])
async def launch_ad(
    ad_id: str = _id_param(),
    current_entity: Entity = Depends(require_admin_session),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Set a paused ad ACTIVE, and its ad group too when that is paused. Only ads this
    dashboard created (an ``ad_created`` audit entry) and only paused ones. A paused
    ad group is switched on only when its daily budget is within the limits. A paused
    campaign stays paused (Resume it on the campaign); the answer says so."""

    async def run() -> dict:
        if ad_id not in await base.dashboard_ad_ids(db):
            raise HTTPException(status_code=409, detail="Only ads created on this "
                                "dashboard can be launched here.")
        async with base._Open(db, edit=True) as api:
            ad = await api.get("ads", ad_id)
            before = str(ad.get("configured_status") or "")
            if before == "ACTIVE":
                raise HTTPException(status_code=409, detail="This ad is already live.")
            if before != "PAUSED":
                raise HTTPException(status_code=409, detail="Only a paused ad can be "
                                    "launched.")
            group_id = str(ad.get("ad_group_id") or "")
            if not base.reddit.valid_account_id(group_id):
                raise HTTPException(status_code=502, detail="Reddit answered an unusable "
                                    "id.")
            group = await api.get("ad_groups", group_id)
            group_paused = str(group.get("configured_status") or "") == "PAUSED"
            if group_paused:
                await _check_group_budget(api, group)
            await api.patch("ads", ad_id, {"configured_status": "ACTIVE"})
            if group_paused:
                await api.patch("ad_groups", group_id, {"configured_status": "ACTIVE"})
            campaign_id = str(ad.get("campaign_id") or group.get("campaign_id") or "")
            campaign_status = None
            if base.reddit.valid_account_id(campaign_id):
                campaign_status = (await api.get("campaigns", campaign_id)).get(
                    "configured_status")
            details = {"id": ad_id, "name": str(ad.get("name") or "")[:200],
                       "ad_group_id": group_id, "campaign_id": campaign_id,
                       "before": {"configured_status": before},
                       "after": {"configured_status": "ACTIVE"},
                       "ad_group_activated": group_paused,
                       "ad_group_daily_budget_usd": base._usd(group.get("goal_value")),
                       "campaign_status": campaign_status}
            await base._audit(db, current_entity, "ad_launched", details)
            return {"changed": True, "id": ad_id, "configured_status": "ACTIVE",
                    "ad_group_activated": group_paused,
                    "campaign_status": campaign_status}

    return await base._audited(db, current_entity, "ad_launch", {"id": ad_id}, run)
