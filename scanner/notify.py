"""Open a GitHub issue (triggering email notification) for each new passing bounty."""

import json
import os
import sys
import urllib.request


def gh_api(method: str, path: str, token: str, payload: dict | None = None) -> dict | list:
    url = f"https://api.github.com{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "bounty-proofs-scanner",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    candidates_path = sys.argv[1] if len(sys.argv) > 1 else "candidates.jsonl"

    if not token or not repo:
        print("Missing GITHUB_TOKEN or GITHUB_REPOSITORY", file=sys.stderr)
        return 1

    if not os.path.exists(candidates_path):
        print(f"No {candidates_path} found; nothing to notify.")
        return 0

    existing_issues = gh_api("GET", f"/repos/{repo}/issues?state=all&per_page=100", token)
    existing_bodies = "\n".join(i.get("body") or "" for i in existing_issues if isinstance(i, dict))

    passing = []
    with open(candidates_path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if item.get("passes_hard_gates"):
                passing.append(item)

    if not passing:
        print("0 candidates passed all hard gates.")
        return 0

    opened = 0
    for c in passing:
        url = c["url"]
        if url in existing_bodies:
            print(f"Already notified: {url}")
            continue

        issue_data = gh_api("GET", f"/repos/{c['repo']}/issues/{c['number']}", token)
        if issue_data.get("locked"):
            print(f"Skipping locked issue: {url}")
            continue

        amt = f"${c['amount_guess_usd']}" if c.get("amount_guess_usd") else "$?"
        title = f"[Bounty Found] {amt} {c['repo']}#{c['number']} (score~{c.get('auto_score_partial', 0)})"
        body = (
            f"@Harry-jain A new bounty candidate passed all automated hard gates:\n\n"
            f"- **Issue:** {url}\n"
            f"- **Title:** {c.get('title')}\n"
            f"- **Amount:** {amt}\n"
            f"- **Language:** {c.get('repo_language')}\n"
            f"- **Platforms:** {', '.join(c.get('platforms_detected') or ['unknown'])}\n"
            f"- **Payout rails needed:** {', '.join(c.get('payout_rails_needed') or ['confirm with maintainer'])}\n"
            f"- **Partial score:** {c.get('auto_score_partial')}/100\n\n"
            f"*(Read the issue thread, CONTRIBUTING, and AI policy before claiming.)*\n"
        )
        gh_api(
            "POST",
            f"/repos/{repo}/issues",
            token,
            {"title": title, "body": body, "assignees": ["Harry-jain"]},
        )
        opened += 1
        print(f"Opened notification issue for {url}")

    print(f"Done. Passing: {len(passing)}, New notifications opened: {opened}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
