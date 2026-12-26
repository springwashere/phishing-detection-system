import os
import asyncio
from OTXv2 import OTXv2
from OTXv2 import IndicatorTypes

class ThreatIntelService:
    def __init__(self):
        self.api_key = os.environ.get("OTX_API_KEY")
        self.otx = OTXv2(self.api_key) if self.api_key else None

    async def check(self, url: str) -> dict:
        if not self.api_key or not self.otx:
            return {"matched": False, "source": None, "unavailable": True}

        try:
            # Wrap synchronous OTX API call in to_thread to keep it async friendly
            result = await asyncio.to_thread(self.otx.get_indicator_details_full, IndicatorTypes.URL, url)
            
            # Analyze pulse info
            pulse_info = result.get('general', {}).get('pulse_info', {})
            pulses = pulse_info.get('pulses', [])
            pulse_count = pulse_info.get('count', 0)
            
            malware_families = set()
            for pulse in pulses:
                if 'malware_families' in pulse and pulse['malware_families']:
                    for val in pulse['malware_families']:
                        m = val.get('display_name') if isinstance(val, dict) else val
                        if m:
                            malware_families.add(m)

            matched = pulse_count > 0
            
            return {
                "matched": matched,
                "source": "AlienVault OTX" if matched else None,
                "pulse_count": pulse_count,
                "malware_families": list(malware_families)
            }

        except Exception as e:
            # Handle all exceptions gracefully and return dict as requested
            return {
                "matched": False,
                "source": None,
                "pulse_count": 0,
                "malware_families": [],
                "error": str(e)
            }

threat_intel_service = ThreatIntelService()
