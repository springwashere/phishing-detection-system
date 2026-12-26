import os
import csv
import socket
import logging
import torch
import concurrent.futures
from urllib.parse import urlparse
from pathlib import Path

try:
    from torch_geometric.data import Data
    import torch_geometric.nn as pyg_nn
    import torch.nn.functional as F
    PYG_AVAILABLE = True
except ImportError:
    PYG_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("train_gnn_graph")

class PhishingGNN(torch.nn.Module):
    def __init__(self, in_channels, hidden_channels, out_channels):
        super(PhishingGNN, self).__init__()
        self.conv1 = pyg_nn.GCNConv(in_channels, hidden_channels)
        self.conv2 = pyg_nn.GCNConv(hidden_channels, out_channels)

    def forward(self, x, edge_index):
        x = self.conv1(x, edge_index)
        x = F.relu(x)
        x = F.dropout(x, p=0.5, training=self.training)
        x = self.conv2(x, edge_index)
        return torch.sigmoid(x)

def resolve_ip(domain: str) -> str:
    """Resolve a domain to its IP address for graph edge construction."""
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None

def build_real_graph(csv_path: Path):
    """Build a domain relationship graph from the URL dataset.
    
    Domains sharing the same IP address are connected by edges,
    enabling the GNN to detect shared phishing infrastructure.
    """
    logger.info(f"Building domain graph from dataset: {csv_path}")
    if not csv_path.exists():
        raise FileNotFoundError(f"Dataset not found: {csv_path}")

    domains = []
    labels = []
    feature_matrix = []
    
    # 1. Parse URLs and extract features
    from ml.feature_extraction import extract_features
    
    with open(csv_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        
        for row in reader:
            url = row['url']
            parsed = urlparse(url)
            domain = parsed.netloc if parsed.netloc else parsed.path.split('/')[0]
            if not domain:
                continue
                
            label = float(row.get('label', 0.0))
            
            # Extract URL features (same features used by XGBoost classifier)
            extracted = extract_features(url)
            feats = list(extracted.values())
                
            domains.append(domain)
            labels.append(label)
            feature_matrix.append(feats)

    if not domains:
        raise ValueError("Dataset is empty or no valid domains could be extracted.")

    num_nodes = len(domains)
    logger.info(f"Parsed {num_nodes} domains from dataset.")
    
    # 2. Resolve domain IPs to find shared-hosting relationships
    logger.info("Resolving domain IPs for edge construction (multi-threaded)...")
    domain_to_ip = {}
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        future_to_dom = {executor.submit(resolve_ip, dom): dom for dom in domains}
        for future in concurrent.futures.as_completed(future_to_dom):
            dom = future_to_dom[future]
            ip = future.result()
            domain_to_ip[dom] = ip

    ip_to_indices = {}
    domain_mapping = {}
    
    for idx, dom in enumerate(domains):
        domain_mapping[dom] = idx
        ip = domain_to_ip[dom]
        if ip:
            if ip not in ip_to_indices:
                ip_to_indices[ip] = []
            ip_to_indices[ip].append(idx)
            
    edges = []
    
    # 3. Create edges between domains sharing the same IP (shared infrastructure)
    for ip, indices in ip_to_indices.items():
        if len(indices) > 1:
            for i in indices:
                for j in indices:
                    if i != j:
                        edges.append([i, j])
                        
    if not edges:
         logger.warning("No shared-IP edges found. Adding self-loops to maintain valid graph structure.")
         for i in range(num_nodes):
              edges.append([i, i])
               
    y = torch.tensor(labels, dtype=torch.float)
    x = torch.tensor(feature_matrix, dtype=torch.float)
    edge_index = torch.tensor(edges, dtype=torch.long).t().contiguous()

    if edge_index.numel() == 0:
        edge_index = torch.zeros((2, 0), dtype=torch.long)
        
    data = Data(x=x, edge_index=edge_index, y=y)
    
    train_mask = torch.rand(num_nodes) < 0.8
    data.train_mask = train_mask
    
    logger.info(f"Graph constructed: {num_nodes} nodes, {edge_index.size(1)} edges.")
    return data, domain_mapping

def main():
    if not PYG_AVAILABLE:
        logger.error("torch_geometric is not installed. Install via: pip install torch-geometric")
        return

    base_dir = Path(__file__).resolve().parent 
    model_dir = base_dir / "models"
    data_dir = base_dir / "data"
    csv_path = data_dir / "url_dataset.csv"
    
    model_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    
    graph_path = data_dir / "domain_graph.pt"
    gnn_path = model_dir / "gnn_domain_model.pt"

    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    
    try:
        graph_data, domain_mapping = build_real_graph(csv_path)
    except Exception as e:
        logger.error(f"Failed to build domain graph: {e}")
        return
        
    graph_data = graph_data.to(device)
    num_features = graph_data.num_node_features
    if num_features == 0:
         logger.error("Feature matrix has zero columns — cannot train GNN.")
         return

    model = PhishingGNN(in_channels=num_features, hidden_channels=64, out_channels=1).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=0.01, weight_decay=5e-4)

    logger.info("Training GNN on domain graph...")
    model.train()
    
    for epoch in range(151):
        optimizer.zero_grad()
        out = model(graph_data.x, graph_data.edge_index).squeeze()
        loss = F.binary_cross_entropy(out[graph_data.train_mask], graph_data.y[graph_data.train_mask])
        loss.backward()
        optimizer.step()
        
        if epoch % 25 == 0:
            logger.info(f"Epoch {epoch:03d} — Loss: {loss.item():.4f}")

    logger.info("GNN training complete.")
    
    state = {
        "graph": graph_data.cpu(),
        "domain_mapping": domain_mapping
    }
    torch.save(state, graph_path)
    torch.save(model.state_dict(), gnn_path)
    
    logger.info(f"Domain graph saved to {graph_path}")
    logger.info(f"GNN model weights saved to {gnn_path}")

if __name__ == "__main__":
    main()
