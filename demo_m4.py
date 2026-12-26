import requests
import json
import time

API_BASE = "http://localhost:8000/api"
TEST_URL = "https://the-internet.herokuapp.com/login"

def print_header(title):
    print("\n" + "="*60)
    print(f"  {title}")
    print("="*60)

def demo_sandbox():
    print_header("MODULE 4 DEMO: PLAYWRIGHT SANDBOX ANALYSIS")
    print(f"Target URL: {TEST_URL}")
    print("Initializing headless browser sandbox environment...")
    time.sleep(1)
    print("Executing JavaScript and analyzing DOM structure...")
    
    try:
        response = requests.post(
            f"{API_BASE}/sandbox-check",
            json={"url": TEST_URL}
        )
        data = response.json()
        print("\n[SANDBOX RESULTS]")
        print(json.dumps(data, indent=2))
        
        if data.get("has_password_form") or data.get("has_hidden_iframe"):
            print("\n>> VERDICT: Suspicious behavior detected in sandbox (Hidden Iframes / Password Forms).")
        else:
            print("\n>> VERDICT: No malicious dynamic execution detected.")
    except Exception as e:
        print(f"Failed to connect to API: {e}")

def demo_cnn():
    print_header("MODULE 4 DEMO: VISUAL CNN BRAND IMPERSONATION ANALYSIS")
    print(f"Target URL: {TEST_URL}")
    print("Capturing page screenshot...")
    time.sleep(1)
    print("Extracting visual features via MobileNetV3...")
    time.sleep(1)
    print("Comparing visual embeddings against known brand anchors...")
    
    try:
        response = requests.post(
            f"{API_BASE}/visual-check",
            json={"url": TEST_URL}
        )
        data = response.json()
        print("\n[CNN VISUAL RESULTS]")
        print(json.dumps(data, indent=2))
        
        if data.get("visual_threat"):
            print("\n>> VERDICT: High visual similarity to protected brand. Brand Impersonation Detected!")
        else:
            print("\n>> VERDICT: Visual layout does not match known protected brands.")
    except Exception as e:
        print(f"Failed to connect to API: {e}")

if __name__ == "__main__":
    demo_sandbox()
    time.sleep(2)
    demo_cnn()
    print("\n" + "="*60)
    print("  MODULE 4 DEMONSTRATION COMPLETE")
    print("="*60 + "\n")
