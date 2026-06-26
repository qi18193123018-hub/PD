"""
视觉相似度模型架构：基于MobileNetV3-Small的轻量孪生网络。
"""
import torch
import torch.nn as nn
import torch.nn.functional as F


class SiameseMobileNetV3(nn.Module):
    """
    Siamese Network for brand page visual similarity.
    
    Architecture:
        Input(3,224,224) -> MobileNetV3-Small (pretrained) 
                       -> AdaptiveAvgPool2d(1)
                       -> FC(960 -> 256) + ReLU + Dropout
                       -> FC(256 -> 128) [embedding]
    
    Training:
        - Contrastive Loss: pulls same-brand pairs together,
          pushes different-brand pairs apart
        - Triplet Loss: anchor-positive < anchor-negative by margin
    
    Inference:
        - Extract 128-dim embedding for each image
        - Cosine similarity = dot(embed_a, embed_b)
    """

    def __init__(self, embedding_dim=128, pretrained=True):
        super().__init__()
        self.embedding_dim = embedding_dim

        try:
            from torchvision.models import mobilenet_v3_small, MobileNet_V3_Small_Weights
            if pretrained:
                backbone = mobilenet_v3_small(weights=MobileNet_V3_Small_Weights.DEFAULT)
            else:
                backbone = mobilenet_v3_small(weights=None)
        except ImportError:
            raise ImportError("torchvision required. Run: pip install torchvision")

        self.features = nn.Sequential(
            backbone.features,
            nn.AdaptiveAvgPool2d(1),
            nn.Flatten(),
        )

        feat_dim = backbone.classifier[0].in_features

        self.projector = nn.Sequential(
            nn.Linear(feat_dim, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(inplace=True),
            nn.Dropout(0.2),
            nn.Linear(256, embedding_dim),
            nn.BatchNorm1d(embedding_dim),
        )

        self._init_weights()

    def _init_weights(self):
        for m in self.projector.modules():
            if isinstance(m, nn.Linear):
                nn.init.kaiming_normal_(m.weight, mode='fan_out', nonlinearity='relu')
                if m.bias is not None:
                    nn.init.constant_(m.bias, 0)

    def forward(self, x):
        feat = self.features(x)
        emb = self.projector(feat)
        emb = F.normalize(emb, p=2, dim=1)
        return emb

    def forward_pair(self, x1, x2):
        """Forward pass for a pair of images, returns embeddings and similarity."""
        emb1 = self.forward(x1)
        emb2 = self.forward(x2)
        sim = F.cosine_similarity(emb1, emb2, dim=1)
        return emb1, emb2, sim

    def forward_triplet(self, anchor, positive, negative):
        """Forward pass for triplet loss."""
        emb_a = self.forward(anchor)
        emb_p = self.forward(positive)
        emb_n = self.forward(negative)
        return emb_a, emb_p, emb_n


class ContrastiveLoss(nn.Module):
    """Contrastive Loss for Siamese Networks.

    L = (1-y)*0.5*D^2 + y*0.5*max(0, margin-D)^2
    where D = Euclidean distance between embeddings
    """

    def __init__(self, margin=1.0):
        super().__init__()
        self.margin = margin

    def forward(self, emb1, emb2, label):
        dist = F.pairwise_distance(emb1, emb2, p=2)
        loss = torch.where(label == 1, 0.5 * torch.pow(dist, 2), 0.5 * torch.pow(torch.clamp(self.margin - dist, min=0), 2))
        return loss.mean()


class TripletLoss(nn.Module):
    """Triplet Loss for metric learning.

    L = max(d(a,p) - d(a,n) + margin, 0)
    """

    def __init__(self, margin=0.5):
        super().__init__()
        self.margin = margin

    def forward(self, anchor, positive, negative):
        d_ap = F.pairwise_distance(anchor, positive, p=2)
        d_an = F.pairwise_distance(anchor, negative, p=2)
        loss = torch.clamp(d_ap - d_an + self.margin, min=0)
        return loss.mean()


class CombinedVisualLoss(nn.Module):
    """Combined Contrastive + Triplet + Classification Loss."""

    def __init__(self, contrastive_margin=1.0, triplet_margin=0.5, alpha=0.4, beta=0.4, gamma=0.2):
        super().__init__()
        self.contrastive = ContrastiveLoss(contrastive_margin)
        self.triplet = TripletLoss(triplet_margin)
        self.alpha = alpha
        self.beta = beta
        self.gamma = gamma

    def forward(self, emb1, emb2, label, anchor=None, pos=None, neg=None):
        total_loss = torch.tensor(0.0)
        n_terms = 0

        c_loss = self.contrastive(emb1, emb2, label)
        total_loss = total_loss + self.alpha * c_loss
        n_terms += 1

        if anchor is not None and pos is not None and neg is not None:
            t_loss = self.triplet(anchor, pos, neg)
            total_loss = total_loss + self.beta * t_loss
            n_terms += 1

        return total_loss / max(n_terms, 1)


class BrandClassifierHead(nn.Module):
    """Optional classification head on top of embeddings."""

    def __init__(self, embedding_dim=128, num_classes=10):
        super().__init__()
        self.head = nn.Sequential(
            nn.Linear(embedding_dim, 64),
            nn.ReLU(inplace=True),
            nn.Dropout(0.3),
            nn.Linear(64, num_classes),
        )

    def forward(self, embedding):
        return self.head(embedding)


def count_parameters(model):
    """Count trainable parameters."""
    return sum(p.numel() for p in model.parameters() if p.requires_grad)
