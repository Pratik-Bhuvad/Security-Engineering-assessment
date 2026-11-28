"""python -m app.check_sources

Run this on a machine with internet access. It confirms that every cask token,
CPE name and response format in use actually works. Also warms the cache.
"""
from .collectors import collect_all
from .config import load_catalog, load_policy
from .models import SoftwareRequest


def main() -> None:
    policy, failures = load_policy(), 0
    for tool in load_catalog():
        request = SoftwareRequest(requester="check", department=policy.departments[0], tool_name=tool.name,
                                  source_type="homebrew", justification="source check")
        if not tool.cask:
            print(f"{tool.name}: skipped (no cask)")
            continue
        for item in collect_all(request, tool, policy):
            facts = item.facts
            if item.status != "ok":
                failures += 1
                note = facts.get("reason")
            elif item.check == "homebrew":
                note = f"version {facts['current_version']} deprecated={facts['deprecated']} disabled={facts['disabled']}"
            elif item.check == "nvd":
                note = f"{facts['total']} CVEs for {facts['version_checked']}, {len(facts['critical'])} critical"
            else:
                note = f"{len(facts['matched'])} known exploited"
            print(f"{tool.name}: {item.check} {item.status}: {note}", flush=True)
    print(f"{failures} check(s) unavailable")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
