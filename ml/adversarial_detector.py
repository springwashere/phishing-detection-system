import logging
import torch
import torch.nn.functional as F

try:
    from sentence_transformers import SentenceTransformer
    ST_AVAILABLE = True
except ImportError:
    ST_AVAILABLE = False

logger = logging.getLogger(__name__)

class AdversarialDetector:
    def __init__(self, model_name: str = "all-MiniLM-L6-v2"):
        self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        self.model = None
        self.model_name = model_name
        self.anchors = {
            "urgency": [
                "You must act immediately before it is too late.",
                "Action required within 24 hours.",
                "Your account will be closed if you do not respond now."
            ],
            "authority": [
                "I am the administrator and I need your compliance.",
                "Message from the IT Helpdesk and Executive Team.",
                "This is a legally binding notice from law enforcement."
            ],
            "fear": [
                "Your account is compromised and suspended.",
                "Final warning before permanent deletion.",
                "You will face legal consequences if you ignore this."
            ],
            "reward": [
                "Congratulations, you have won a massive cash prize!",
                "Claim your free gift card immediately.",
                "You are the lucky winner of the draw."
            ],
            "trust": [
                "As discussed in our meeting last week regarding the invoice.",
                "Please review the attached confidential document as discussed.",
                "I am writing to follow up on our previous conversation."
            ],
            "malware_delivery": [
                "Please download the attached file to view the invoice.",
                "Click here to install the required security update.",
                "The attached document contains the details you requested."
            ],
            "extortion": [
                "I have infected your computer with a virus.",
                "I recorded you through your webcam.",
                "Pay me in Bitcoin or I will release your private videos."
            ],
            "curiosity": [
                "Check out this embarrassing photo I found of you.",
                "You have a new secret message waiting.",
                "See who has been viewing your profile recently."
            ],
            "sympathy": [
                "Please help us raise funds for the disaster victims.",
                "I am stranded abroad and desperately need money to get home.",
                "Your donation can save a life today."
            ],
            "fomo": [
                "Don't miss out on this exclusive once-in-a-lifetime opportunity.",
                "Limited time offer, only a few spots remaining.",
                "This crypto investment will double your money in 24 hours if you act now."
            ],
            "tech_support": [
                "Your annual subscription to GeekSquad has been automatically renewed for $499.",
                "We have detected multiple viruses on your computer. Call support now.",
                "Your device drivers are severely outdated and causing system errors."
            ]
        }
        self.anchor_embeddings = {}
        
    def load(self) -> bool:
        if not ST_AVAILABLE:
            logger.warning("sentence-transformers not installed. Adversarial detection disabled.")
            return False

        try:
            logger.info(f"Loading SentenceTransformer for adversarial detection ({self.model_name})...")
            self.model = SentenceTransformer(self.model_name, device=self.device)
            # Precompute anchor embeddings
            for intent, sentences in self.anchors.items():
                embeds = self.model.encode(sentences, convert_to_tensor=True, device=self.device)
                self.anchor_embeddings[intent] = embeds
            logger.info("Adversarial detector loaded successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to load AdversarialDetector: {e}")
            return False

    def predict(self, text: str) -> dict:
        if self.model is None:
            return {"adversarial_score": 0.0, "tactics_detected": [], "flags": []}

        if not text or len(text.strip()) < 10:
            return {"adversarial_score": 0.0, "tactics_detected": [], "flags": []}

        try:
            # Encode target text
            text_embed = self.model.encode([text], convert_to_tensor=True, device=self.device)

            tactics_detected = {}
            for intent, anchors_emb in self.anchor_embeddings.items():
                # Cosine similarity
                sim_scores = F.cosine_similarity(text_embed, anchors_emb)
                max_score = float(sim_scores.max().cpu().numpy())
                
                # Threshold for a match
                if max_score > 0.45:
                    tactics_detected[intent] = max_score

            # Sort detected tactics by confidence
            sorted_tactics = dict(sorted(tactics_detected.items(), key=lambda item: item[1], reverse=True))

            # High adversarial score implies severe manipulation clustering
            score = min(1.0, len(sorted_tactics) * 0.25 + sum(sorted_tactics.values()) * 0.5)

            flags = [f"{t}({v:.2f})" for t, v in sorted_tactics.items()]
            
            return {
                "adversarial_score": round(score, 4),
                "tactics_detected": list(sorted_tactics.keys()),
                "flags": flags,
            }
            
        except Exception as e:
            logger.error(f"Adversarial inference error: {e}")
            return {"adversarial_score": 0.0, "tactics_detected": [], "flags": []}
