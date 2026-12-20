from app.ml.features import FEATURE_NAMES, extract_features
from app.preprocessing.url_processor import preprocess_url


def test_feature_vector_length():
    purl = preprocess_url("https://example.com/login?next=home")
    feats = extract_features(purl)
    assert len(feats) == len(FEATURE_NAMES)
    assert all(isinstance(v, float) for v in feats)
