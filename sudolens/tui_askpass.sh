#!/bin/sh
# sudo -A helper for TUI actions (see docs/tech-spec.md, privilege broker). sudo runs it as the invoking user and reads the password from
# its stdout. Hardening rules:
#   - the password goes only to stdout, to sudo; it is never written to a file, a log, stderr or an argument
#   - nothing is cached: no temp files, no variables kept, and sudolens runs sudo with -k so no sudo ticket either
#   - sudo's prompt text ($1) is deliberately ignored, never interpolated into the AppleScript
#   - stderr is discarded so a failure cannot echo dialog contents; cancelling exits nonzero with no output
umask 077
ulimit -c 0 2>/dev/null
PATH=/usr/bin:/bin
export PATH
exec /usr/bin/osascript -e 'text returned of (display dialog "Enter your macOS administrator password to continue." default answer "" with hidden answer buttons {"Cancel", "Continue"} default button "Continue" with title "sudolens")' 2>/dev/null
