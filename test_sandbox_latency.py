import asyncio
import sys
import os
import json

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from backend.services.sandbox_service import sandbox_service

URLS = [
    "http://example.com",
    "https://google.com",
    "https://wikipedia.org",
    "https://github.com",
    "https://microsoft.com",
    "https://yahoo.com",
    "https://reddit.com",
    "https://bing.com",
    "https://apple.com",
    "https://amazon.com",
    "http://neverssl.com",
    "http://example.org",
    "http://example.net",
    "https://news.ycombinator.com",
    "https://stackoverflow.com",
    "https://lobste.rs",
    "https://duckduckgo.com",
    "https://mozilla.org",
    "https://ubuntu.com",
    "https://debian.org",
    "https://archlinux.org",
    "https://www.w3.org/",
    "https://developer.mozilla.org",
    "https://python.org",
    "https://rust-lang.org"
]

async def run_test():
    latencies = []
    print(f"Running sandbox analysis on {len(URLS)} URLs...")
    for idx, url in enumerate(URLS):
        print(f"Testing [{idx+1}/{len(URLS)}] {url}...")
        try:
            res = await sandbox_service.analyze(url, timeout=15)
            latency = res.get("sandbox_latency_ms")
            if latency is not None:
                latencies.append(latency)
            print(f"  Latency: {latency:.2f}ms" if latency else "  Error/No latency")
        except Exception as e:
            print(f"  Error: {e}")
            
    if not latencies:
        print("No latencies collected.")
        return
        
    avg_latency = sum(latencies) / len(latencies)
    min_latency = min(latencies)
    max_latency = max(latencies)
    
    print("\n--- Sandbox Latency Results ---")
    print(f"Total URLs Tested: {len(latencies)}")
    print(f"Average: {avg_latency:.2f} ms")
    print(f"Minimum: {min_latency:.2f} ms")
    print(f"Maximum: {max_latency:.2f} ms")
    
if __name__ == "__main__":
    asyncio.run(run_test())
