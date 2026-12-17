#!/usr/bin/env python3
"""Security settings module for sudolens CLI - lock, sleep, screen saver."""

import json
import subprocess
import os
import sys
from typing import Any, Dict, List, Union

from sudolens.command import interactive_menu as cmd_menu, interactive_select, setup_completion, suggest_command
from sudolens.command import pause_for_enter

try:
    from rich.console import Console
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

console = Console() if RICH_AVAILABLE else None


class SecuritySettings:
    """Manage macOS security settings."""

    def __init__(self, verbose: bool = False):
        self.verbose = verbose

    def _run_cmd(self, cmd: Union[str, List[str]], stderr: bool = True) -> tuple[bool, str]:
        """Pass an argv list for anything containing values: lists run with shell=False."""
        try:
            if isinstance(cmd, (list, tuple)):
                argv = [str(part) for part in cmd]
                result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
                return result.returncode == 0, result.stdout + (result.stderr if stderr else "")
            result = subprocess.run(
                cmd, shell=True, capture_output=True, text=True, timeout=30
            )
            return result.returncode == 0, result.stdout + result.stderr
        except Exception as e:
            return False, str(e)

    def lock_screen(self) -> bool:
        """Lock the screen immediately."""
        success, _ = self._run_cmd("/usr/bin/pmset displaysleepnow")
        if not success:
            success, _ = self._run_cmd("osascript -e 'tell application \"System Events\" to keystroke \"q\" using {command down, control down}'")
        return success

    def sleep_display(self) -> bool:
        """Put display to sleep."""
        success, _ = self._run_cmd("/usr/bin/pmset displaysleepnow")
        return success

    def sleep_computer(self) -> bool:
        """Put computer to sleep."""
        success, _ = self._run_cmd("pmset sleepnow")
        return success

    def get_display_settings(self) -> dict:
        """Get current display/screen saver settings."""
        settings = {}

        success, output = self._run_cmd("defaults -currentHost read com.apple.screensaver")
        if success and output:
            for line in output.split('\n'):
                if ':' in line:
                    key, value = line.split(':', 1)
                    settings[key.strip()] = value.strip()

        success, output = self._run_cmd("defaults -currentHost read com.apple.screensaver askForPassword")
        if success:
            settings['password_after_sleep'] = output.strip() == '1'

        success, output = self._run_cmd("defaults -currentHost read com.apple.screensaver askForPasswordDelay")
        if success:
            try:
                settings['password_delay'] = int(output.strip())
            except ValueError:
                settings['password_delay'] = 0

        return settings

    def get_energy_settings(self) -> dict:
        """Get energy/power settings."""
        settings = {}

        success, output = self._run_cmd("pmset -g")
        if success:
            for line in output.split('\n'):
                if 'sleep' in line.lower():
                    settings['sleep_on_power'] = line.strip()
                elif 'display sleep' in line.lower():
                    settings['display_sleep'] = line.strip()
                elif 'disksleep' in line.lower():
                    settings['disk_sleep'] = line.strip()
                elif 'standbydelay' in line.lower():
                    parts = line.split()
                    if len(parts) >= 2:
                        settings['standby_delay'] = parts[1]

        return settings

    def set_screen_lock(self, minutes: int = 5) -> bool:
        """Set screen to lock after X minutes."""
        self._run_cmd(["defaults", "-currentHost", "write", "com.apple.screensaver", "idleTime", str(minutes * 60)])
        success, _ = self._run_cmd("killall Screensaver 2>/dev/null || true")
        return True

    def enable_password_after_sleep(self, delay: int = 0) -> bool:
        """Require password after sleep/screen saver."""
        self._run_cmd(["defaults", "-currentHost", "write", "com.apple.screensaver", "askForPassword", "-int", "1"])
        self._run_cmd(["defaults", "-currentHost", "write", "com.apple.screensaver", "askForPasswordDelay", "-int", str(delay)])
        return True

    def disable_password_after_sleep(self) -> bool:
        """Do not require password after sleep."""
        self._run_cmd("defaults -currentHost write com.apple.screensaver askForPassword -int 0")
        return True

    def set_display_sleep(self, minutes: int, power: bool = True) -> bool:
        """Set display sleep time in minutes."""
        success, _ = self._run_cmd(["pmset", "-a", "displaysleep", str(minutes)])
        return success

    def get_firewall_connection_info(self) -> dict:
        """Get firewall and connection info."""
        info = {}

        success, output = self._run_cmd("/usr/libexec/ApplicationFirewall/socketfilterfw --getblockall")
        if success:
            info['block_all'] = "on" in output.lower()

        success, output = self._run_cmd("/usr/libexec/ApplicationFirewall/socketfilterfw --getloggingmode")
        if success:
            info['logging'] = output.strip()

        return info

    def _sort_settings(self, settings: Dict[str, Any], sort_by: str) -> Dict[str, Any]:
        """Sort settings by key (for consistent output)."""
        if sort_by == "key":
            return dict(sorted(settings.items()))
        return settings

    def show_status(self, json_output: bool = False, sort_by: str = "key") -> None:
        """Display security settings status."""
        display = self.get_display_settings()
        energy = self.get_energy_settings()
        fw = self.get_firewall_connection_info()

        display = self._sort_settings(display, sort_by)
        energy = self._sort_settings(energy, sort_by)
        fw = self._sort_settings(fw, sort_by)

        if json_output:
            import json
            print(json.dumps({
                "display": display,
                "energy": energy,
                "firewall": fw
            }, indent=2))
            return

        if RICH_AVAILABLE and console:
            console.print("\n[bold]macOS Security Settings[/bold]\n")

            idle = display.get('idleTime', '0')
            idle_min = int(idle) // 60 if idle.isdigit() else 0
            console.print(f"[cyan]Screen Lock:[/cyan] {idle_min} minutes")

            pwd_delay = display.get('password_delay', 0)
            pwd_req = display.get('password_after_sleep', False)
            console.print(f"[cyan]Password after sleep:[/cyan] {'Yes' if pwd_req else 'No'} (delay: {pwd_delay}s)")

            disp_sleep = energy.get('display_sleep', 'Unknown')
            if 'display sleep' in disp_sleep.lower():
                parts = disp_sleep.split()
                for i, p in enumerate(parts):
                    if p.lower() == 'sleep' and i > 0:
                        console.print(f"[cyan]Display Sleep:[/cyan] {parts[i-1]} minutes")
                        break

            console.print(f"[cyan]Firewall logging:[/cyan] {fw.get('logging', 'Unknown')}")
            console.print(f"[cyan]Block all:[/cyan] {'Yes' if fw.get('block_all') else 'No'}")

            console.print()
        else:
            print("=== macOS Security Settings ===\n")
            print(f"Screen lock: {int(idle)//60 if idle.isdigit() else 0} min")
            print(f"Password after sleep: {pwd_req} (delay: {pwd_delay}s)")
            print(f"Display sleep: {energy.get('display_sleep', 'Unknown')}")

    def set_setting(self, key: str, value: str = None) -> bool:
        """Set a specific setting. Values are validated as whole numbers and passed as argv (no shell)."""
        saver = "/usr/bin/defaults"
        fixed = {
            "password-enable": [saver, "-currentHost", "write", "com.apple.screensaver", "askForPassword", "-int", "1"],
            "password-disable": [saver, "-currentHost", "write", "com.apple.screensaver", "askForPassword", "-int", "0"],
        }
        if key not in fixed and key not in {"lock-time", "password-delay", "display-sleep"}:
            print(f"Unknown setting: {key}")
            return False
        argv = fixed.get(key)
        if argv is None:
            try:
                number = int(str(value).strip())
            except (TypeError, ValueError):
                print(f"{key} needs a whole number, got {value!r}")
                return False
            if number < 0 or number > 100000:
                print(f"{key} must be between 0 and 100000, got {number}")
                return False
            if key == "lock-time":  # minutes
                argv = [saver, "-currentHost", "write", "com.apple.screensaver", "idleTime", str(number * 60)]
            elif key == "password-delay":
                argv = [saver, "-currentHost", "write", "com.apple.screensaver", "askForPasswordDelay", "-int", str(number)]
            else:  # display-sleep: pmset -a changes system power settings and needs administrator rights
                from sudolens import privilege

                code, out, err = privilege.run_privileged(["/usr/bin/pmset", "-a", "displaysleep", str(number)],
                                                          control_id="security.set")
                if code == 0:
                    print(f"Set {key} = {value}")
                else:
                    print(f"Failed to set {key}: {(err or out).strip() or f'exit {code}'}")
                return code == 0
        success, _ = self._run_cmd(argv)
        if success:
            print(f"Set {key} = {value}")
        return success


def interactive_menu(ss: SecuritySettings, json_output: bool = False):
    """Interactive menu for security settings."""
    while True:
        action = cmd_menu([
            ("status", "status", "Show current security settings"),
            ("lock", "lock", "Lock screen immediately"),
            ("sleep", "sleep", "Put display to sleep"),
            ("computer-sleep", "computer-sleep", "Put computer to sleep"),
            ("set", "set", "Set a security setting"),
        ], title="Security Settings - Interactive Mode")

        if action is None:
            print("Goodbye!")
            break

        if action == "status":
            ss.show_status(json_output=json_output)
        elif action == "lock":
            ss.lock_screen()
            print("Screen locked")
        elif action == "sleep":
            ss.sleep_display()
            print("Display sleeping")
        elif action == "computer-sleep":
            ss.sleep_computer()
            print("Computer sleeping")
        elif action == "set":
            print("\nAvailable settings:")
            print("  lock-time <minutes>        - Screen lock timeout")
            print("  password-delay <seconds>   - Password delay after sleep")
            print("  password-enable            - Require password after sleep")
            print("  password-disable           - Don't require password")
            print("  display-sleep <minutes>    - Display sleep timeout")
            key = input("\nSetting key: ").strip()
            if key in ("lock-time", "password-delay", "display-sleep"):
                value = input("Value: ").strip()
                ss.set_setting(key, value)
            elif key in ("password-enable", "password-disable"):
                ss.set_setting(key, "")
            else:
                print("Unknown setting")

        pause_for_enter()


def main():
    import argparse
    parser = argparse.ArgumentParser(description="sudolens Security Settings")
    parser.add_argument("action", nargs="?", choices=["status", "lock", "sleep", "set", "computer-sleep"], help="Action to perform (omit for interactive mode)")
    parser.add_argument("key", nargs="?", help="Setting key")
    parser.add_argument("value", nargs="?", help="Setting value")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("--sort", choices=["key"], help="Sort by: key")
    setup_completion(parser)
    args = parser.parse_args()

    ss = SecuritySettings(verbose=args.verbose)

    if not args.action:
        interactive_menu(ss, args.json)
        return

    if args.action == "status":
        ss.show_status(json_output=args.json, sort_by=args.sort or "key")
    elif args.action == "lock":
        ss.lock_screen()
    elif args.action == "sleep":
        ss.sleep_display()
    elif args.action == "computer-sleep":
        ss.sleep_computer()
    elif args.action == "set":
        if args.key:
            ss.set_setting(args.key, args.value)
        else:
            print("Usage: sudolens security set <key> [value]")


if __name__ == "__main__":
    main()