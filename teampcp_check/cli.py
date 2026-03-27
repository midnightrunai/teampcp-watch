"""
teampcp-check CLI — Scan your Python environment for TeamPCP compromises.
"""

import sys
import argparse
import importlib.metadata
from . import __version__
from .data import get_database, is_compromised

# ANSI colors (with Windows fallback)
try:
    import os
    if os.name == 'nt' and not os.environ.get('TERM'):
        RED = YELLOW = GREEN = BOLD = RESET = CYAN = DIM = ''
    else:
        RED = '\033[91m'
        YELLOW = '\033[93m'
        GREEN = '\033[92m'
        CYAN = '\033[96m'
        BOLD = '\033[1m'
        DIM = '\033[2m'
        RESET = '\033[0m'
except Exception:
    RED = YELLOW = GREEN = BOLD = RESET = CYAN = DIM = ''

BANNER = f"""{RED}{BOLD}
 ████████╗███████╗ █████╗ ███╗   ███╗██████╗  ██████╗██████╗
    ██╔══╝██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔════╝██╔══██╗
    ██║   █████╗  ███████║██╔████╔██║██████╔╝██║     ██████╔╝
    ██║   ██╔══╝  ██╔══██║██║╚██╔╝██║██╔═══╝ ██║     ██╔═══╝
    ██║   ███████╗██║  ██║██║ ╚═╝ ██║██║     ╚██████╗██║
    ╚═╝   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝      ╚═════╝╚═╝{RESET}
{DIM}  Supply Chain Attack Intelligence · v{__version__} · midnightrun.ai{RESET}
"""


def get_installed_packages():
    """Get all installed packages and their versions."""
    packages = {}
    try:
        for dist in importlib.metadata.distributions():
            name = dist.metadata.get('Name', '').lower()
            version = dist.metadata.get('Version', '')
            if name and version:
                packages[name] = version
    except Exception as e:
        print(f"{YELLOW}Warning: Could not enumerate all packages: {e}{RESET}", file=sys.stderr)
    return packages


def format_compromised(pkg_name, version, pkg_data):
    """Format a compromised package finding."""
    lines = []
    lines.append(f"\n{RED}{BOLD}  ┌─ 🚨 COMPROMISED: {pkg_name}=={version}{RESET}")
    lines.append(f"{RED}  │  CVSS Score: {pkg_data.get('cvss_score', 'N/A')} — {pkg_data.get('severity', '').upper()}{RESET}")

    if pkg_data.get('special_technique'):
        lines.append(f"{RED}  │  ⚠ NOVEL TECHNIQUE: {pkg_data['special_technique']}{RESET}")

    lines.append(f"{RED}  │{RESET}")
    lines.append(f"{RED}  │  Payload: {RESET}{pkg_data.get('payload_behavior', 'Unknown')[:120]}...")
    lines.append(f"{RED}  │{RESET}")

    if pkg_data.get('exfil_endpoints'):
        lines.append(f"{RED}  │  C2 Endpoints:{RESET}")
        for ep in pkg_data['exfil_endpoints']:
            lines.append(f"{RED}  │    · {ep}{RESET}")
        lines.append(f"{RED}  │{RESET}")

    lines.append(f"{YELLOW}  │  REMEDIATION: {pkg_data.get('remediation', 'Downgrade to a safe version immediately.')}{RESET}")
    lines.append(f"{RED}  └{'─' * 60}{RESET}")
    return '\n'.join(lines)


def scan_environment(args):
    """Scan all installed packages."""
    print(BANNER)

    offline = getattr(args, 'offline', False)
    print(f"{DIM}Fetching latest database...{RESET}", end='', flush=True)
    db, source = get_database(offline=offline)
    print(f"\r{DIM}Database: {source} (v{db.get('database_version', '?')}) — {db.get('attack_status', '?')} attack{RESET}")
    print()

    print(f"{BOLD}Scanning installed packages...{RESET}")
    installed = get_installed_packages()

    if not installed:
        print(f"{YELLOW}No packages found. Try running in a virtualenv.{RESET}")
        return 1

    print(f"{DIM}Found {len(installed)} installed packages.{RESET}\n")

    findings = []
    for pkg_name, version in sorted(installed.items()):
        compromised, pkg_data = is_compromised(pkg_name, version, db)
        if compromised:
            findings.append((pkg_name, version, pkg_data))

    if findings:
        print(f"{RED}{BOLD}⚠ ALERT: Found {len(findings)} compromised package(s) in your environment!{RESET}\n")
        for pkg_name, version, pkg_data in findings:
            print(format_compromised(pkg_name, version, pkg_data))
        print(f"\n{BOLD}Full database:{RESET} https://midnightrun.ai/teampcp-watch/")
        print(f"{BOLD}Open source:{RESET}  https://github.com/midnightrunai/teampcp-watch")
        return 1
    else:
        print(f"{GREEN}{BOLD}✓ No TeamPCP compromised packages found in your environment.{RESET}")
        print(f"\n{DIM}Checked against {len(db.get('packages', []))} known compromised packages.")
        print(f"Attack status: {db.get('attack_status', 'UNKNOWN')} — stay vigilant.{RESET}")
        print(f"\n{DIM}Database: https://midnightrun.ai/teampcp-watch/{RESET}")
        return 0


def check_single(args):
    """Check a single package."""
    if not args.package:
        print(f"{YELLOW}Error: --package is required{RESET}", file=sys.stderr)
        return 1

    offline = getattr(args, 'offline', False)
    db, source = get_database(offline=offline)

    pkg_name = args.package.lower()
    version = getattr(args, 'version', None)

    if version:
        compromised, pkg_data = is_compromised(pkg_name, version, db)
        if compromised:
            print(format_compromised(pkg_name, version, pkg_data))
            return 1
        else:
            # Check if package is in database at all
            packages = db.get('packages', [])
            in_db = any(p['name'].lower() == pkg_name for p in packages)
            if in_db:
                pkg_info = next(p for p in packages if p['name'].lower() == pkg_name)
                print(f"{GREEN}✓ {pkg_name}=={version} is not a compromised version.{RESET}")
                print(f"{DIM}  Note: {pkg_name} IS in the TeamPCP database — these versions ARE compromised: {', '.join(pkg_info.get('compromised_versions', []))}{RESET}")
            else:
                print(f"{GREEN}✓ {pkg_name}=={version} is not in the TeamPCP database.{RESET}")
                print(f"{DIM}  Note: absence from this database does not guarantee safety.{RESET}")
            return 0
    else:
        # Check all versions in database for this package
        packages = db.get('packages', [])
        matches = [p for p in packages if p['name'].lower() == pkg_name]
        if matches:
            pkg = matches[0]
            compromised_versions = pkg.get('compromised_versions', [])
            print(f"\n{YELLOW}{BOLD}⚠ {pkg_name} IS in the TeamPCP database.{RESET}")
            print(f"  Compromised versions: {RED}{', '.join(compromised_versions)}{RESET}")
            print(f"  Safe versions: {GREEN}{pkg.get('safe_versions', 'Unknown')}{RESET}")
            print(f"  CVSS: {pkg.get('cvss_score', 'N/A')} — {pkg.get('severity', '?').upper()}")
            if pkg.get('special_technique'):
                print(f"  {RED}⚠ NOVEL TECHNIQUE: {pkg['special_technique']}{RESET}")
            print(f"\n  Remediation: {pkg.get('remediation', 'Downgrade to a safe version.')}")
            return 0
        else:
            print(f"{GREEN}✓ {pkg_name} is not in the TeamPCP compromised packages database.{RESET}")
            print(f"{DIM}  Note: database tracks confirmed TeamPCP compromises only.{RESET}")
            return 0


def main():
    parser = argparse.ArgumentParser(
        description='Scan your Python environment for TeamPCP supply chain attack compromises.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  teampcp-check                           Scan all installed packages
  teampcp-check --package litellm        Check if litellm is in the database
  teampcp-check --package telnyx --version 4.87.1   Check specific version
  teampcp-check --offline                Scan without fetching latest data

Database: https://midnightrun.ai/teampcp-watch/
GitHub:   https://github.com/midnightrunai/teampcp-watch
        """
    )
    parser.add_argument('--package', '-p', help='Check a specific package (skip full scan)')
    parser.add_argument('--version', '-v', help='Package version to check (use with --package)')
    parser.add_argument('--offline', action='store_true', help='Use embedded database, no network requests')
    parser.add_argument('--json', '-j', action='store_true', help='Output results as JSON')
    parser.add_argument('--version-info', action='version', version=f'teampcp-check {__version__}')

    args = parser.parse_args()

    if args.json:
        import json as json_module
        offline = getattr(args, 'offline', False)
        db, source = get_database(offline=offline)

        if args.package:
            version = getattr(args, 'version', None) or ''
            compromised, pkg_data = is_compromised(args.package, version, db) if version else (False, None)
            result = {
                "package": args.package,
                "version": version or None,
                "compromised": compromised,
                "data": pkg_data,
                "database_version": db.get('database_version'),
                "source": source,
            }
        else:
            installed = get_installed_packages()
            findings = []
            for pkg_name, version in sorted(installed.items()):
                compromised, pkg_data = is_compromised(pkg_name, version, db)
                if compromised:
                    findings.append({"package": pkg_name, "version": version, "data": pkg_data})
            result = {
                "scanned": len(installed),
                "compromised_found": len(findings),
                "findings": findings,
                "database_version": db.get('database_version'),
                "source": source,
            }

        print(json_module.dumps(result, indent=2))
        return 0 if not result.get('compromised') and not result.get('compromised_found') else 1

    if args.package:
        return check_single(args)
    else:
        return scan_environment(args)


if __name__ == '__main__':
    sys.exit(main())
