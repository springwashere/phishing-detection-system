
import sys; sys.path.insert(0, '.');
from backend.services.ml_service import ml_service;
import asyncio;

async def test():
    await ml_service.load_models()
    print('FEMA:', await ml_service.get_url_verdict('https://disasterassistance.gov/'))
    print('DuckDNS:', await ml_service.get_url_verdict('https://my-home-server.duckdns.org/login'))
    print('Netlify:', await ml_service.get_url_verdict('https://my-portfolio-login.netlify.app/'))

asyncio.run(test())
