import sys; sys.path.insert(0, '.');
from backend.services.ml_service import ml_service;
from backend.database import init_db;
import asyncio;

async def test():
    await init_db()
    await ml_service.load_models()
    
    urls = [
        'https://secure.fscb.com/',
        'https://online.capitalbankmd.com/',
        'https://myaccount.paymybill.com/',
        'https://mychart.ochsner.org/mychart/',
        'https://login.ezpassnj.com/',
        'https://secure.texas.gov/',
        'https://online.firstbankonline.com/',
        'https://www.billerweb.com/dpk/',
        'https://secure.pennmutual.com/'
    ]
    
    for u in urls:
        res = await ml_service.get_url_verdict(u)
        print(f"{u} -> {res['tier']} ({res['confidence']})")

asyncio.run(test())
