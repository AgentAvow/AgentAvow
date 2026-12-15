#!/bin/sh
# AgentAvow hook launcher. Runs one hook script with the first working Python 3.
# It looks first at fixed system places (by absolute path), then for python3, python
# and the Windows launcher (py -3) on PATH, each resolved to an absolute path. Each is
# tried with a one-line version check first, because on Windows "python3" is often a
# Microsoft Store stub that exists but does not run. Python runs with -E -s: it
# ignores PYTHON* variables (such as PYTHONPATH or PYTHONSTARTUP) and the user's
# site-packages, so nothing outside the plugin is loaded into the hook. With no working
# Python, it prints nothing and exits 0 (fail-open): the session and the tool call go
# ahead as if the hook were not installed. Reads no environment settings and sends
# nothing.
script="$1"
[ -f "$script" ] || exit 0

# Fixed places, tried first. On macOS /usr/bin/python3 is a stub that may ask to install
# the developer tools, so the tools' own copy is named instead.
fixed="/opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3 /bin/python3"
if [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
  fixed="/opt/homebrew/bin/python3 /usr/local/bin/python3 /Library/Frameworks/Python.framework/Versions/Current/bin/python3 /Library/Developer/CommandLineTools/usr/bin/python3"
fi

works() {
  "$@" -E -s -c "import sys; sys.exit(sys.version_info[0] != 3)" </dev/null >/dev/null 2>&1
}

for py in $fixed; do
  if [ -x "$py" ] && works "$py"; then
    exec "$py" -E -s "$script"
  fi
done

for name in python3 python; do
  py=$(command -v "$name" 2>/dev/null) || continue
  case "$py" in /*) ;; *) continue ;; esac
  if works "$py"; then
    exec "$py" -E -s "$script"
  fi
done

py=$(command -v py 2>/dev/null) || exit 0
case "$py" in /*) ;; *) exit 0 ;; esac
if works "$py" -3; then
  exec "$py" -3 -E -s "$script"
fi
exit 0
