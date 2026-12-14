// AgentAvow: send Google Ads spend to the admin dashboard, once a day.
//
// Setup (once):
//   1. Google Ads -> Tools -> Bulk actions -> Scripts -> "+" (new script).
//   2. Paste this whole file. Put the server's AD_SPEND_INGEST_TOKEN (from
//      .env.secrets) in place of PASTE_TOKEN_HERE below.
//   3. Authorize when Google asks, then Preview: the log should say
//      "AgentAvow answered 200".
//   4. Set Frequency to Daily and save.
//
// What it does: reads the last 14 complete days (the account's time zone, today left
// out) of cost, impressions and clicks per ad group and day, for every campaign whose
// name starts with a year ("2026-...", "2027-..."), and POSTs them to AgentAvow. The
// server maps each ad group name to our ad tag (utm_content) and each campaign name to
// utm_campaign, the same way it reads a pasted Google Ads CSV. Each day + campaign +
// ad group replaces what the dashboard holds, so re-sending the same 14 days every
// night picks up Google's late adjustments and never double counts. No Google Ads API
// developer token is needed.
//
// Keep the token inside Google Ads only; never commit it anywhere.

const TOKEN = 'PASTE_TOKEN_HERE';

const ENDPOINT = 'https://agentavow.com/api/v1/admin/ad-spend/ingest';
// GAQL LIKE: "_" is any one character, so this matches 2026-..., 2027-..., and so on.
const CAMPAIGN_PATTERN = '20__-%';

function main() {
  if (!TOKEN || TOKEN === 'PASTE_TOKEN_HERE') {
    throw new Error('Paste the AD_SPEND_INGEST_TOKEN into the TOKEN line first.');
  }

  // LAST_14_DAYS is the 14 days before today, so every day in it is complete.
  const query =
    'SELECT segments.date, campaign.name, ad_group.name, ' +
    'metrics.cost_micros, metrics.impressions, metrics.clicks ' +
    'FROM ad_group ' +
    "WHERE segments.date DURING LAST_14_DAYS AND campaign.name LIKE '" +
    CAMPAIGN_PATTERN + "'";

  const rows = [];
  const it = AdsApp.report(query).rows();
  while (it.hasNext()) {
    const r = it.next();
    rows.push({
      day: r['segments.date'], // YYYY-MM-DD
      campaign: r['campaign.name'],
      ad_group: r['ad_group.name'],
      // Micros to dollars, two decimals, sent as a string so nothing is lost to floats.
      cost: (Number(r['metrics.cost_micros']) / 1e6).toFixed(2),
      impressions: Number(r['metrics.impressions']),
      clicks: Number(r['metrics.clicks']),
    });
  }

  if (!rows.length) {
    Logger.log('No ad group rows in the last 14 days for campaigns named like "' +
               CAMPAIGN_PATTERN + '". Nothing sent.');
    return;
  }

  const response = UrlFetchApp.fetch(ENDPOINT, {
    method: 'post',
    contentType: 'application/json',
    headers: { 'X-Ad-Spend-Token': TOKEN },
    payload: JSON.stringify({ channel: 'google', rows: rows }),
    muteHttpExceptions: true,
  });

  const code = response.getResponseCode();
  // Never log the token or the request headers; the response body holds no secret.
  Logger.log('Sent ' + rows.length + ' rows. AgentAvow answered ' + code + ': ' +
             response.getContentText().slice(0, 500));
  if (code !== 200) {
    // A failed run shows in Google Ads' script history, and Google can email on it.
    throw new Error('AgentAvow ingest failed with HTTP ' + code + '.');
  }
}
