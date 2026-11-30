from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, ConfigDict, Field


class FlowAnalyzeRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    src_ip: Optional[str] = Field(default=None, description="Source IP address")
    dst_ip: Optional[str] = Field(default=None, description="Destination IP address")
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Optional[str] = Field(default=None, description="Network protocol (e.g., tcp, udp, icmp)")
    flow: Dict[str, Any] = Field(
        default_factory=dict,
        description="Optional nested flow feature dictionary; top-level numeric features are also accepted.",
    )

    def to_feature_dict(self) -> Dict[str, Any]:
        excluded = {"src_ip", "dst_ip", "src_port", "dst_port", "protocol", "flow"}
        merged: Dict[str, Any] = dict(self.flow)
        for key, value in self.model_dump(exclude=excluded).items():
            if value is not None:
                merged[key] = value
        return merged


class FeatureExplanation(BaseModel):
    feature: str
    shap_value: float
    direction: Literal["increases_risk", "decreases_risk"]


class FlowAnalyzeResponse(BaseModel):
    alert: bool
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    attack_category: str
    confidence: float
    anomaly_score: float
    is_anomaly: bool
    explanations: List[FeatureExplanation] = Field(default_factory=list)