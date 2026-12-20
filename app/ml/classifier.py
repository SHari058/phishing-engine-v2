import os
from dataclasses import dataclass
import joblib
import numpy as np
from app.core.config import settings
from app.ml.features import extract_features
from app.preprocessing.url_processor import ProcessedURL


@dataclass
class MLPrediction:
    available: bool
    model_version: str | None
    phishing_probability: float | None


class PhishingMLClassifier:
    def __init__(self, model_path: str | None = None):
        self.model_path = model_path or settings.model_path
        self.model = None
        self.model_version = None
        self.metrics: dict | None = None
        self.reload()

    def reload(self) -> None:
        if os.path.exists(self.model_path):
            bundle = joblib.load(self.model_path)
            if isinstance(bundle, dict) and "model" in bundle:
                self.model = bundle["model"]
                self.model_version = bundle.get("version", "unknown")
                self.metrics = bundle.get("metrics")
            else:
                self.model = bundle
                self.model_version = os.path.basename(self.model_path)

    def predict(self, purl: ProcessedURL) -> MLPrediction:
        if self.model is None:
            return MLPrediction(available=False, model_version=None, phishing_probability=None)
        features = np.array([extract_features(purl)], dtype=float)
        prob = float(self.model.predict_proba(features)[0][1])
        return MLPrediction(available=True, model_version=self.model_version, phishing_probability=prob)
