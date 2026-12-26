import urllib.request
import json
data = json.dumps({"subject": "test", "body": "test body"}).encode('utf-8')
req = urllib.request.Request('http://127.0.0.1:8000/api/check-email', data=data, headers={'Content-Type': 'application/json'})
try:
    response = urllib.request.urlopen(req)
    print(response.read().decode())
except Exception as e:
    print(e)
