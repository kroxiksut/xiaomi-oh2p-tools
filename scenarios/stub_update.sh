#!/bin/sh
# offline test wrapper for catch_burn_window.py on Linux/CI
exec python3 "$(dirname "$0")/stub_update.py" "$@"
