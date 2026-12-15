#!/bin/sh
# AgentAvow hook launcher. Runs one hook script with the first working Python 3.9 or
# newer (the hooks' minimum), always by absolute path, in this order:
#   1. fixed system places;
#   2. python3, then python, on PATH, used only when the file it resolves to (links
#      followed) sits under your account's home folder, /opt/homebrew, /usr/local or
#      /usr (on Windows: also the Windows and Program Files folders); pyenv shims are
#      skipped, because they pick a version from the project folder;
#   3. pyenv's own installs, ~/.pyenv/versions/*/bin/python3 (last name first);
#   4. the Windows launcher (py -3), under the same rule as 2.
# Each candidate is tried with a one-line version check first (on Windows "python3" is
# often a Microsoft Store stub that exists but does not run; an old system Python is
# too old). Python runs with -E -s: it ignores PYTHON* variables (such as PYTHONPATH or
# PYTHONSTARTUP) and the user's site-packages, so nothing outside the plugin is loaded
# into the hook. With no working Python, it prints nothing and exits 0 (fail-open): the
# session and the tool call go ahead as if the hook were not installed. Reads no
# environment settings and sends nothing.
script="$1"
[ -f "$script" ] || exit 0

# A system tool by absolute path ("" when it is not in /usr/bin or /bin).
tool() {
  for d in /usr/bin /bin; do
    if [ -x "$d/$1" ]; then printf '%s' "$d/$1"; return 0; fi
  done
  return 1
}

os=$(u=$(tool uname) && "$u" -s 2>/dev/null)

# Fixed places, tried first. On macOS /usr/bin/python3 is a stub that may ask to install
# the developer tools, so the tools' own copy is named instead.
fixed="/opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 /bin/python3"
if [ "$os" = "Darwin" ]; then
  fixed="/opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /Library/Developer/CommandLineTools/usr/bin/python3"
fi

works() {
  "$@" -E -s -c "import sys; sys.exit(sys.version_info < (3, 9))" </dev/null >/dev/null 2>&1
}

run() {  # run the hook with this interpreter (and its extra flag, if any) and stop
  exec "$@" -E -s "$script"
}

for py in $fixed; do
  if [ -x "$py" ] && works "$py"; then run "$py"; fi
done

# The account's home folder from the user database (~name), not $HOME.
acct=""
if idt=$(tool id); then
  user=$("$idt" -un 2>/dev/null)
  case "$user" in
    ""|*[!A-Za-z0-9._-]*) ;;
    *) acct=$(eval "printf '%s' ~$user") ;;
  esac
  case "$acct" in /*) ;; *) acct="" ;; esac
fi

# The real file a command resolves to, links followed; "" when that can't be told.
real() {
  if r=$(tool realpath); then "$r" "$1" 2>/dev/null && return 0; fi
  if r=$(tool readlink); then "$r" -f "$1" 2>/dev/null && return 0; fi
  return 1
}

# One more trusted folder; always empty in the shipped file (tests set it in a copy).
trusted_extra=""

trusted() {  # whether a resolved interpreter path sits in a place a project can't plant
  if [ -n "$trusted_extra" ]; then
    case "$1" in "$trusted_extra"/*) return 0 ;; esac
  fi
  case "$1" in
    */shims/*) return 1 ;;
    /opt/homebrew/*|/usr/local/*|/usr/*) return 0 ;;
  esac
  case "$os" in
    MINGW*|MSYS*|CYGWIN*)
      case "$1" in
        /[a-zA-Z]/[Ww]indows/*|"/"[a-zA-Z]"/Program Files"*) return 0 ;;
      esac ;;
  esac
  if [ -n "$acct" ]; then
    case "$1" in "$acct"/*) return 0 ;; esac
  fi
  return 1
}

for name in python3 python; do
  py=$(command -v "$name" 2>/dev/null) || continue
  case "$py" in /*) ;; *) continue ;; esac
  case "$py" in */shims/*) continue ;; esac
  resolved=$(real "$py") || continue
  trusted "$resolved" || continue
  if works "$resolved"; then run "$resolved"; fi
done

if [ -n "$acct" ] && [ -d "$acct/.pyenv/versions" ]; then
  newest_first=""
  for py in "$acct"/.pyenv/versions/*/bin/python3; do
    if [ -x "$py" ]; then newest_first="$py
$newest_first"; fi
  done
  saved_ifs=$IFS
  IFS='
'
  for py in $newest_first; do
    if works "$py"; then run "$py"; fi
  done
  IFS=$saved_ifs
fi

py=$(command -v py 2>/dev/null) || exit 0
case "$py" in /*) ;; *) exit 0 ;; esac
resolved=$(real "$py") || exit 0
trusted "$resolved" || exit 0
if works "$resolved" -3; then run "$resolved" -3; fi
exit 0
