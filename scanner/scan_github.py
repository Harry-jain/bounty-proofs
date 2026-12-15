#!/usr/bin/env python3
"""
scan_github.py - discover and vet open-source bounty issues on GitHub.

Stdlib only. Needs a GitHub token for sane rate limits:
  export GITHUB_TOKEN=...   (or just run `gh auth login`; the script falls back to `gh auth token`)

Usage:
  # discover + vet candidates, write JSONL (one candidate per line)
  python scan_github.py --profile ~/bounty-hunter/profile.json --out candidates.jsonl

  # vet a single issue you found by hand
  python scan_github.py --vet https://github.com/owner/repo/issues/123

The script only SURFACES SIGNALS. A human-readable verdict is printed, but the agent
must still read the issue thread, CONTRIBUTING and any AI policy before claiming.
"""
import argparse
import base64
import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
MAINTAINER_ASSOC = {"OWNER", "MEMBER", "COLLABORATOR"}

# Which payout rail each bounty platform needs on the contributor side.
# Verify these in references/india-payouts.md before relying on them.
PLATFORM_RAILS = {
    "algora": "stripe_business",
    "opire": "stripe_business",
    "polar": "stripe_business",
    "bountyhub": "paypal_business",
    "paypal": "paypal_business",
    "payoneer": "payoneer",
    "wise": "wise",
    "usdc": "crypto_wallet",
    "usdt": "crypto_wallet",
    "crypto": "crypto_wallet",
    "superteam": "crypto_wallet",
}

AI_WORDS = re.compile(r"\b(AI|LLMs?|Copilot|ChatGPT|Claude|Gemini|generative|machine[- ]generated|agentic|agents?)\b", re.I)
AI_RESTRICT = re.compile(
    r"(not\s+(accept|allow|permit|welcome)|no\s+(ai|llm)|\bban(ned)?\b|prohibit|forbid|disallow|"
    r"will\s+be\s+closed|auto[- ]?clos|zero[- ]tolerance|pre-?approved|must\s+be\s+approved|only\s+allowed)",
    re.I,
)
AMOUNT = re.compile(r"\$\s?(\d[\d,]*)(?:\.\d+)?")
CLAIM_WORDS = re.compile(r"(/attempt|/try|/claim|i['’]?ll take|i can take|working on (this|it)|i['’]?m on it|assign me)", re.I)


def token():
    t = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if t:
        return t
    try:
        return subprocess.check_output(["gh", "auth", "token"], text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return None


TOKEN = token()
RATE_LIMITED = False  # set when GitHub throttles us and we give up waiting


def gh(path, params=None, accept="application/vnd.github+json", retries=3):
    global RATE_LIMITED
    url = path if path.startswith("http") else API + path
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
    req = urllib.request.Request(url)
    req.add_header("Accept", accept)
    req.add_header("User-Agent", "bounty-hunter-skill")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    if TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                reset = e.headers.get("X-RateLimit-Reset")
                remaining = e.headers.get("X-RateLimit-Remaining")
                wait = 30
                if reset and remaining == "0":
                    wait = max(5, int(reset) - int(time.time()) + 2)
                elif e.headers.get("Retry-After"):
                    wait = int(e.headers["Retry-After"]) + 1
                if wait > 120:
                    sys.stderr.write(f"[rate-limit] would need to wait {wait}s; set GITHUB_TOKEN and retry later\n")
                    RATE_LIMITED = True
                    return None
                sys.stderr.write(f"[rate-limit] sleeping {wait}s\n")
                time.sleep(wait)
                continue
            if e.code in (404, 410, 451):
                return None
            if e.code >= 500:
                time.sleep(2 * (attempt + 1))
                continue
            sys.stderr.write(f"[http {e.code}] {url}\n")
            return None
        except Exception as e:  # network blip
            sys.stderr.write(f"[net] {e}\n")
            time.sleep(2 * (attempt + 1))
    return None


def parse_dt(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def days_ago(s):
    d = parse_dt(s)
    if not d:
        return None
    return (dt.datetime.now(dt.timezone.utc) - d).days


def parse_issue_url(url):
    m = re.match(r"https?://github\.com/([^/]+)/([^/]+)/issues/(\d+)", url.strip())
    if not m:
        raise SystemExit(f"Not a GitHub issue URL: {url}")
    return m.group(1), m.group(2), int(m.group(3))


def load_profile(path):
    defaults = {
        "languages": [],
        "extra_labels": [],
        "min_amount_usd": 10,
        "excluded_orgs": [],
        "payout_rails_available": [],
        "search_days": 120,
        "github_user": "",
    }
    if path and os.path.exists(os.path.expanduser(path)):
        with open(os.path.expanduser(path)) as f:
            defaults.update(json.load(f))
    return defaults


def find_amounts(texts):
    out = []
    for t in texts:
        for m in AMOUNT.finditer(t or ""):
            try:
                out.append(int(m.group(1).replace(",", "")))
            except ValueError:
                pass
    return out


def detect_platforms(texts):
    blob = " ".join(t or "" for t in texts).lower()
    return sorted({p for p in PLATFORM_RAILS if p in blob})


def read_repo_text(owner, repo, paths):
    found = {}
    for p in paths:
        data = gh(f"/repos/{owner}/{repo}/contents/{p}")
        if isinstance(data, dict) and data.get("content"):
            try:
                found[p] = base64.b64decode(data["content"]).decode("utf-8", "replace")
            except Exception:
                pass
    return found


def ai_policy(owner, repo):
    files = read_repo_text(
        owner,
        repo,
        [
            "CONTRIBUTING.md",
            ".github/CONTRIBUTING.md",
            "AI_POLICY.md",
            ".github/AI_POLICY.md",
            "AGENTS.md",
            "CLAUDE.md",
            "docs/CONTRIBUTING.md",
        ],
    )
    hits, restrictive = [], False
    for fname, text in files.items():
        for line in text.splitlines():
            if AI_WORDS.search(line):
                clean = line.strip()[:240]
                hits.append(f"{fname}: {clean}")
                if AI_RESTRICT.search(line):
                    restrictive = True
    level = "restrictive" if restrictive else ("mentions" if hits else "none")
    return {"level": level, "files_checked": sorted(files.keys()), "lines": hits[:10]}


def vet(owner, repo, number, profile):
    issue = gh(f"/repos/{owner}/{repo}/issues/{number}")
    if not issue:
        return {"url": f"https://github.com/{owner}/{repo}/issues/{number}", "error": "issue not found or inaccessible"}
    r = gh(f"/repos/{owner}/{repo}") or {}
    if not r or RATE_LIMITED:
        return {
            "url": issue["html_url"],
            "repo": f"{owner}/{repo}",
            "number": number,
            "error": "incomplete data (rate limit or repo not readable). Authenticate with `gh auth login` or set GITHUB_TOKEN, then retry. Gates were NOT evaluated.",
        }
    comments = gh(f"/repos/{owner}/{repo}/issues/{number}/comments", {"per_page": 100}) or []
    timeline = gh(f"/repos/{owner}/{repo}/issues/{number}/timeline", {"per_page": 100}) or []
    closed_prs = gh(f"/repos/{owner}/{repo}/pulls", {"state": "closed", "per_page": 50, "sort": "updated", "direction": "desc"}) or []

    labels = [l["name"] for l in issue.get("labels", [])]
    assignees = [a["login"] for a in issue.get("assignees", [])]

    # --- funding / amount signals
    bounty_comments = [c for c in comments if re.search(r"bounty|reward|\$\d", c.get("body") or "", re.I)]
    amounts_labels = find_amounts(labels)
    amounts_comments = find_amounts([c["body"] for c in bounty_comments][:10])
    amounts_text = find_amounts([issue.get("title"), issue.get("body")])
    amount_guess = (amounts_labels or amounts_comments or amounts_text or [None])[0]
    platforms = detect_platforms(labels + [c.get("body") for c in bounty_comments] + [issue.get("body")])
    funded_by_login = sorted({c["user"]["login"] for c in bounty_comments if c.get("user")})[:5]

    # --- maintainer responsiveness
    m_comments = [c for c in comments if c.get("author_association") in MAINTAINER_ASSOC]
    last_m_issue = max((parse_dt(c["created_at"]) for c in m_comments), default=None)
    days_since_m_issue = (dt.datetime.now(dt.timezone.utc) - last_m_issue).days if last_m_issue else None

    # external merged PRs in repo (180d)
    ext_merged, merge_days = 0, []
    maint_merged_recent = False
    for pr in closed_prs:
        if not pr.get("merged_at"):
            continue
        d = days_ago(pr["merged_at"])
        if d is not None and d <= 180 and pr.get("author_association") not in MAINTAINER_ASSOC:
            ext_merged += 1
            created = parse_dt(pr["created_at"])
            merged = parse_dt(pr["merged_at"])
            if created and merged:
                merge_days.append((merged - created).days)
        if d is not None and d <= 60:
            maint_merged_recent = True
    merge_days.sort()
    median_merge_days = merge_days[len(merge_days) // 2] if merge_days else None

    # --- competition
    competing_prs = []
    for ev in timeline:
        if ev.get("event") == "cross-referenced":
            src = (ev.get("source") or {}).get("issue") or {}
            if "pull_request" in src and src.get("state") == "open":
                competing_prs.append(src.get("html_url"))
    recent_claims = [
        {"user": c["user"]["login"], "days_ago": days_ago(c["created_at"]), "text": (c["body"] or "")[:120]}
        for c in comments
        if c.get("user")
        and c.get("author_association") not in MAINTAINER_ASSOC
        and CLAIM_WORDS.search(c.get("body") or "")
        and (days_ago(c["created_at"]) or 999) <= 30
    ]
    comments_total = issue.get("comments", len(comments))
    maintainer_replied_ever = bool(m_comments)

    # --- repo health
    pushed_days = days_ago(r.get("pushed_at"))
    license_ok = bool(r.get("license"))
    archived = bool(r.get("archived"))
    contrib_exists = bool(gh(f"/repos/{owner}/{repo}/contents/CONTRIBUTING.md") or gh(f"/repos/{owner}/{repo}/contents/.github/CONTRIBUTING.md"))
    ci_exists = bool(gh(f"/repos/{owner}/{repo}/contents/.github/workflows"))

    policy = ai_policy(owner, repo)

    # --- payout compatibility
    needed_rails = sorted({PLATFORM_RAILS[p] for p in platforms})
    have = set(profile.get("payout_rails_available", []))
    if not needed_rails:
        payout = "unknown_confirm_with_maintainer"
    elif have.intersection(needed_rails):
        payout = "compatible"
    else:
        payout = "incompatible_with_profile"

    gates = {
        "open": issue.get("state") == "open",
        "unassigned": not assignees,
        "no_competing_pr": not competing_prs,
        "no_recent_claims": not recent_claims,
        "maintainer_alive_60d": (days_since_m_issue is not None and days_since_m_issue <= 60) or maint_merged_recent,
        "external_merges_ge_2": ext_merged >= 2,
        "repo_active_90d": (pushed_days is not None and pushed_days <= 90) and not archived,
        "has_license": license_ok,
        "not_waiting_room": not (comments_total >= 30 and not maintainer_replied_ever),
        "funding_signal": bool(platforms) or bool(amounts_labels) or bool(m_comments and amounts_comments),
        "ai_policy_not_restrictive": policy["level"] != "restrictive",
        "payout_not_incompatible": payout != "incompatible_with_profile",
        "meets_min_amount": (amount_guess is None) or amount_guess >= profile.get("min_amount_usd", 10),
        "org_not_excluded": owner.lower() not in [o.lower() for o in profile.get("excluded_orgs", [])],
    }

    # --- partial auto score (agent adds manual points per references/credibility-checklist.md)
    s = 0
    if days_since_m_issue is not None and days_since_m_issue <= 14:
        s += 20
    elif gates["maintainer_alive_60d"]:
        s += 10
    s += 20 if ext_merged >= 5 else (10 if ext_merged >= 2 else 0)
    s += 15 if (gates["no_competing_pr"] and gates["no_recent_claims"]) else 0
    s += 10 if platforms else 0
    s += 10 if (pushed_days is not None and pushed_days <= 30) else 0
    s += 5 if (r.get("stargazers_count", 0) >= 100) else 0
    s += 5 if (days_ago(issue.get("updated_at")) or 999) <= 30 else 0
    s += 5 if comments_total <= 15 else 0
    s += 5 if contrib_exists else 0
    s += 5 if ci_exists else 0

    failed = [k for k, v in gates.items() if not v]
    return {
        "url": issue["html_url"],
        "repo": f"{owner}/{repo}",
        "number": number,
        "title": issue.get("title"),
        "labels": labels,
        "amount_guess_usd": amount_guess,
        "amounts_seen": sorted(set(amounts_labels + amounts_comments + amounts_text)),
        "platforms_detected": platforms,
        "funding_comment_authors": funded_by_login,
        "payout_status": payout,
        "payout_rails_needed": needed_rails,
        "created_days_ago": days_ago(issue.get("created_at")),
        "updated_days_ago": days_ago(issue.get("updated_at")),
        "comments": comments_total,
        "assignees": assignees,
        "competing_prs": competing_prs,
        "recent_claims": recent_claims[:5],
        "days_since_maintainer_comment_on_issue": days_since_m_issue,
        "external_merged_prs_180d": ext_merged,
        "median_days_open_to_merge": median_merge_days,
        "repo_stars": r.get("stargazers_count"),
        "repo_language": r.get("language"),
        "repo_pushed_days_ago": pushed_days,
        "repo_license": (r.get("license") or {}).get("spdx_id"),
        "has_contributing": contrib_exists,
        "has_ci": ci_exists,
        "ai_policy": policy,
        "gates": gates,
        "failed_gates": failed,
        "passes_hard_gates": not failed,
        "auto_score_partial": s,
        "note": "Partial score only. Read the thread, CONTRIBUTING and AI policy, then add manual points.",
    }


def build_queries(profile):
    days = int(profile.get("search_days", 120))
    since = (dt.date.today() - dt.timedelta(days=days)).isoformat()
    base = f"is:issue is:open archived:false updated:>={since} no:assignee"
    labels = ['"💎 Bounty"', "bounty", '"Paid Bounty"']
    labels += [f'"{l}"' for l in profile.get("extra_labels", [])]
    langs = profile.get("languages") or [None]
    queries = []
    for lab in labels:
        for lang in langs:
            q = f"label:{lab} {base}"
            if lang:
                q += f" language:{lang}"
            queries.append(q)
    queries.append(f'"/bounty $" in:comments {base}')
    return queries


def discover(profile, limit):
    seen, urls = set(), []
    for q in build_queries(profile):
        data = gh("/search/issues", {"q": q, "sort": "updated", "order": "desc", "per_page": 30})
        time.sleep(2.2 if TOKEN else 7)  # search API: 30/min with token, 10/min without
        if not data:
            continue
        for it in data.get("items", []):
            u = it["html_url"]
            if u in seen or "/pull/" in u:
                continue
            seen.add(u)
            urls.append(u)
            if len(urls) >= limit:
                return urls
    return urls


def human_line(c):
    if c.get("error"):
        return f"[ERROR] {c.get('url')} {c['error']}"
    verdict = "PASS" if c.get("passes_hard_gates") else "FAIL:" + ",".join(c.get("failed_gates", []))
    amt = c.get("amount_guess_usd")
    return f"[{verdict}] ${amt if amt is not None else '?'} {c.get('repo')}#{c.get('number')} score~{c.get('auto_score_partial')} {c.get('url')}"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", default=os.path.expanduser("~/bounty-hunter/profile.json"))
    ap.add_argument("--out", default="candidates.jsonl")
    ap.add_argument("--vet", help="vet a single GitHub issue URL and print JSON")
    ap.add_argument("--max", type=int, default=40, help="max issues to vet in discovery mode")
    args = ap.parse_args()

    if not TOKEN:
        sys.stderr.write("[warn] no GitHub token found. Rate limits will be very low. Run `gh auth login` or set GITHUB_TOKEN.\n")

    profile = load_profile(args.profile)

    if args.vet:
        o, r, n = parse_issue_url(args.vet)
        result = vet(o, r, n, profile)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        print("\n" + human_line(result), file=sys.stderr)
        return

    urls = discover(profile, args.max)
    if RATE_LIMITED and not urls:
        raise SystemExit("GitHub rate limit hit before any results. Authenticate (`gh auth login` or GITHUB_TOKEN) and retry.")
    sys.stderr.write(f"[discover] {len(urls)} candidate issues\n")
    results = []
    for u in urls:
        o, r, n = parse_issue_url(u)
        if o.lower() in [x.lower() for x in profile.get("excluded_orgs", [])]:
            continue
        res = vet(o, r, n, profile)
        results.append(res)
        sys.stderr.write(human_line(res) + "\n")
    results.sort(key=lambda c: (bool(c.get("error")), not c.get("passes_hard_gates", False), -(c.get("auto_score_partial") or 0)))
    with open(args.out, "w", encoding="utf-8") as f:
        for c in results:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")
    passed = sum(1 for c in results if c.get("passes_hard_gates"))
    print(f"Wrote {len(results)} candidates to {args.out}; {passed} pass all hard gates.")


if __name__ == "__main__":
    main()
