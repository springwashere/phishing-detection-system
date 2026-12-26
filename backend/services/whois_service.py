import asyncio
import whois
from datetime import datetime
import time

class WHOISService:
    def __init__(self):
        self.cache = {}
        self.ttl = 3600  # 1 hour in seconds

    async def lookup(self, domain: str) -> dict:
        try:
            # Check cache
            current_time = time.time()
            if domain in self.cache:
                cached_data, timestamp = self.cache[domain]
                if current_time - timestamp < self.ttl:
                    return cached_data

            # Run synchronous whois lookup in a thread to prevent blocking
            try:
                domain_info = await asyncio.wait_for(
                    asyncio.to_thread(whois.whois, domain), 
                    timeout=5.0
                )
            except asyncio.TimeoutError:
                return {"domain_age_days": -1, "error": "WHOIS timeout"}
            
            # Handle creation_date (can be list or single datetime or string)
            creation_date = domain_info.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]
            
            domain_age_days = -1
            if isinstance(creation_date, datetime):
                delta = datetime.now() - creation_date
                domain_age_days = max(0, delta.days)

            # Handle expiration_date (can be list or single datetime)
            expiration_date = domain_info.expiration_date
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]

            result = {
                "creation_date": creation_date.isoformat() if isinstance(creation_date, datetime) else str(creation_date) if creation_date else None,
                "expiration_date": expiration_date.isoformat() if isinstance(expiration_date, datetime) else str(expiration_date) if expiration_date else None,
                "registrar": domain_info.registrar,
                "country": domain_info.country,
                "domain_age_days": domain_age_days
            }

            # Store in cache
            self.cache[domain] = (result, current_time)
            return result

        except Exception as e:
            return {
                "domain_age_days": -1,
                "error": str(e)
            }

whois_service = WHOISService()
