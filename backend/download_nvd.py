import json, os, time, requests
from pathlib import Path

API_KEY = os.environ.get("NVD_API_KEY", "")
if not API_KEY:
    print("WARNING: NVD_API_KEY env var not set. Set it to your NVD API key from https://nvd.nist.gov/developers/request-an-api-key")
    print("Without a key, requests are rate-limited to ~5 per 30 seconds.")
API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HEADERS = {"apiKey": API_KEY, "User-Agent": "PentestPlatform/1.0"}
OUT = Path("data/nvd")
OUT.mkdir(parents=True, exist_ok=True)

for year in [2026, 2025]:
    all_vulns = []
    chunks = [
        (f"{year}-01-01", f"{year}-04-30"),
        (f"{year}-05-01", f"{year}-08-28"),
        (f"{year}-08-29", f"{year}-12-26"),
        (f"{year}-12-27", f"{year}-12-31"),
    ]
    for start, end in chunks:
        start_idx = 0
        while True:
            url = f"{API}?pubStartDate={start}T00:00:00.000&pubEndDate={end}T23:59:59.999&resultsPerPage=200&startIndex={start_idx}"
            for retry in range(5):
                try:
                    r = requests.get(url, headers=HEADERS, timeout=120)
                    if r.status_code == 200:
                        break
                    if r.status_code == 503:
                        wait = 2 ** (retry + 1)
                        print(f"  503 retry {retry+1}/5, wait {wait}s")
                        time.sleep(wait)
                    else:
                        print(f"  HTTP {r.status_code}: {r.text[:200]}")
                        break
                except Exception as e:
                    print(f"  Error: {e}, retry {retry+1}/5")
                    time.sleep(5)
            else:
                print(f"  Failed after 5 retries, skip page {start_idx}")
                break

            data = r.json()
            vulns = data.get("vulnerabilities", [])
            all_vulns.extend(vulns)
            total = data.get("totalResults", 0)
            print(f"  {year} {start}~{end} page {start_idx}: +{len(vulns)} ({len(all_vulns)} total of {total})")

            start_idx += 200
            if start_idx >= total:
                break
            time.sleep(2.0)

        if all_vulns:
            path = OUT / f"nvdcve-2.0-{year}.json"
            path.write_text(json.dumps({"vulnerabilities": all_vulns}), encoding="utf-8")
            print(f"  -> saved {len(all_vulns)} CVEs to {path} ({path.stat().st_size/1024/1024:.1f}MB)")

    print(f"Year {year} DONE: {len(all_vulns)} CVEs\n")

print("All done!")
