"""Test safety: nothing in the suite may touch the real host's state directory or Keychain."""
import os

# Inherited by every child process a test starts, so no run can migrate ~/.msp or read the old Keychain item.
os.environ["SUDOLENS_NO_MIGRATE"] = "1"
