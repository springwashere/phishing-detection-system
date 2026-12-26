import requests

# Send raw JSON with invalid escape sequences (simulating what Gmail sends)
raw_json = b'{"sender":"a@b.com","subject":"test","body":"C:\\Users\\test click http://evil.xyz/login","urls":[]}'
res = requests.post(
    'http://127.0.0.1:8000/api/check-email',
    data=raw_json,
    headers={'Content-Type': 'application/json'},
    timeout=30
)
print('STATUS:', res.status_code)
print(res.text[:300])
