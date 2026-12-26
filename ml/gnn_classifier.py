import os
import torch
import logging
from pathlib import Path

# Load PyTorch Geometric (optional dependency)
try:
    from torch_geometric.data import Data
    import torch_geometric.nn as pyg_nn
    import torch.nn.functional as F
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False

logger = logging.getLogger(__name__)

if PYG_AVAILABLE:
    class PhishingGNN(torch.nn.Module):
        def __init__(self, in_channels, hidden_channels, out_channels):
            super(PhishingGNN, self).__init__()
            # Two-layer graph convolution network for domain classification
            self.conv1 = pyg_nn.GCNConv(in_channels, hidden_channels)
            self.conv2 = pyg_nn.GCNConv(hidden_channels, out_channels)

        def forward(self, x, edge_index):
            x = self.conv1(x, edge_index)
            x = F.relu(x)
            x = F.dropout(x, p=0.5, training=self.training)
            x = self.conv2(x, edge_index)
            # Sigmoid output: probability score between 0 and 1
            return torch.sigmoid(x)

class DomainGNNClassifier:
    """
    Graph Neural Network for domain-level phishing classification.
    
    Status: Architectural framework. Requires a domain relationship graph
    dataset for full training. When the graph is unavailable, inference
    falls back to the XGBoost+RF ensemble.
    """
    def __init__(self, model_dir: str = "ml/models/"):
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model_path = Path(model_dir) / "gnn_domain_model.pt"
        self.graph_path = Path(model_dir).parent / "data" / "domain_graph.pt"
        self.model = None
        self.graph_data = None
        self.domain_to_idx = {}

    def load(self) -> bool:
        """Load GNN model weights and domain graph topology."""
        if not PYG_AVAILABLE:
            logger.warning("torch_geometric not installed; GNN classifier disabled.")
            return False

        try:
            logger.info("Initializing Graph Neural Network (GNN) module...")
            
            # Load pre-built domain graph if available
            if self.graph_path.exists() and self.model_path.exists():
                logger.info(f"Loading domain graph from {self.graph_path}")
                state = torch.load(self.graph_path, map_location=self.device, weights_only=False)
                self.graph_data = state["graph"]
                self.domain_to_idx = state["domain_mapping"]
                
                logger.info("Loading GNN model weights...")
                self.model = PhishingGNN(
                    in_channels=self.graph_data.num_node_features,
                    hidden_channels=64,
                    out_channels=1
                ).to(self.device)
                self.model.load_state_dict(torch.load(self.model_path, map_location=self.device, weights_only=True))
                self.model.eval()
            else:
                logger.warning("GNN model/graph not found. Framework is ready but requires training data.")
                self.model = None
                self._initialize_stub_graph()

            return True
        except Exception as e:
            logger.error(f"GNN load failed: {e}")
            return False

    def _initialize_stub_graph(self):
        """Initialize an empty stub graph to prevent crashes when no trained graph is available."""
        self.domain_to_idx = {}
        if PYG_AVAILABLE:
            self.graph_data = Data(
                x=torch.zeros((1, 10), dtype=torch.float),
                edge_index=torch.zeros((2, 0), dtype=torch.long)
            )

    def predict(self, domain: str) -> dict:
        """Predict phishing probability for a domain using graph relationships."""
        if not PYG_AVAILABLE or self.model is None or not self.graph_data:
            return {
                "verdict": "Unknown",
                "phishing_probability": 0.0,
                "confidence": 0.0,
                "in_graph": False,
                "message": "GNN unavailable or domain not in graph."
            }

        try:
            if domain not in self.domain_to_idx:
                # Domain not in graph — defer to XGBoost/RF ensemble
                return {
                    "verdict": "Unknown", 
                    "phishing_probability": 0.0, 
                    "confidence": 0.0,
                    "in_graph": False,
                    "message": "Domain not in graph. Deferring to URL ensemble classifier."
                }

            idx = self.domain_to_idx[domain]
            
            with torch.no_grad():
                self.graph_data = self.graph_data.to(self.device)
                logits = self.model(self.graph_data.x, self.graph_data.edge_index)
                prob = logits[idx].item()
                
            verdict = "Phishing" if prob >= 0.70 else "Safe"
            
            return {
                "verdict": verdict,
                "phishing_probability": prob,
                "confidence": abs(prob - 0.5) * 2,
                "in_graph": True,
                "message": "GNN graph analysis completed."
            }
        except Exception as e:
            logger.error(f"GNN inference error: {e}")
            return {"verdict": "Unknown", "phishing_probability": 0.0, "confidence": 0.0, "in_graph": False}
