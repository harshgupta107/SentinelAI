import os
os.environ['USE_TF']='0'
import os, pandas as pd, numpy as np
from collections import defaultdict
BASE=os.environ.get("SENTINEL_HOME","data")
os.makedirs(BASE,exist_ok=True)
path=os.path.join(BASE,"BGL.csv")
if not os.path.exists(path):
    import requests
    response=requests.get("https://raw.githubusercontent.com/logpai/loghub/master/BGL/BGL_2k.log_structured.csv",timeout=60)
    response.raise_for_status()
    from io import BytesIO
    data=pd.read_csv(BytesIO(response.content))
    if len(data)!=2000: raise ValueError("Expected BGL 2k")
    data.to_csv(path,index=False)
df_clean=pd.read_csv(path).fillna({"Node":"Unknown","Type":"Unknown","NodeRepeat":"Unknown"})
df_clean["Anomaly"]=(df_clean.Label!="-").astype(int)
df_clean["Content"]=df_clean.Content.str.split().str.join(" ")
relevance_config={"threshold":0.65}
from langchain_core.documents import Document

documents = []

for _, row in df_clean.iterrows():

    text = (
        f"Component: {row['Component']}\n"
        f"Severity: {row['Level']}\n"
        f"Message: {row['Content']}"
    )

    metadata = {
        "line_id": int(row["LineId"]),
        "node": str(row["Node"]),
        "timestamp": int(row["Timestamp"]),
        "component": str(row["Component"]),
        "level": str(row["Level"]),
        "event_id": str(row["EventId"])
    }

    documents.append(
        Document(
            page_content=text,
            metadata=metadata
        )
    )


from sentence_transformers import SentenceTransformer
import torch

device = "cpu"

embedding_model = SentenceTransformer(
    ("data/BAAI/bge-small-en-v1.5" if os.path.isfile("data/BAAI/bge-small-en-v1.5/model.safetensors") else "BAAI/bge-small-en-v1.5"),
    device=device
)


texts = [doc.page_content for doc in documents]

embeddings = embedding_model.encode(
    texts,
    batch_size=64,
    show_progress_bar=True,
    normalize_embeddings=True,
    convert_to_numpy=True
)

embeddings = np.ascontiguousarray(
    embeddings, dtype=np.float32
)


import faiss

dimension = embeddings.shape[1]

index = faiss.IndexFlatIP(dimension)

index.add(embeddings)


from rank_bm25 import BM25Okapi
import re

def tokenize(text):
    return re.findall(r"[a-z0-9]+", text.lower())

tokenized_corpus = [
    tokenize(doc.page_content)
    for doc in documents
]

bm25 = BM25Okapi(tokenized_corpus)


technical_dictionary = {
    "memory translation": ["TLB", "DTLB"],
    "address translation": ["TLB", "DTLB"],
    "translation error": ["TLB", "interrupt"],
    "network": ["socket", "connection", "stream"],
    "memory": ["DDR", "memory"],
    "storage": ["disk", "storage", "I/O"],
    "timeout": ["timeout", "expired"],
    "application failure": ["terminated", "fatal"],
    "socket": ["ciod", "stream", "connection"]
}

def expand_query(query):

    extra_terms = []

    for key, values in technical_dictionary.items():
        if key in query.lower():
            extra_terms.extend(values)

    extra_terms = list(dict.fromkeys(extra_terms))

    return (query + " " + " ".join(extra_terms)).strip()


query = "Memory access and translation errors in the kernel"


from collections import defaultdict
import numpy as np

def hybrid_search(query, top_k=5, rrf_k=60):

    expanded_query = expand_query(query)

    # Semantic retrieval
    instruction = (
        "Represent this sentence for searching relevant passages: "
    )

    query_vector = embedding_model.encode(
        [instruction + expanded_query],
        normalize_embeddings=True,
        convert_to_numpy=True
    ).astype("float32")

    _, dense_indices = index.search(
        query_vector,
        index.ntotal
    )

    # Keyword retrieval
    bm25_scores = bm25.get_scores(
        tokenize(expanded_query)
    )

    sparse_indices = np.argsort(-bm25_scores)

    sparse_indices = [
        int(i) for i in sparse_indices
        if bm25_scores[i] > 0
    ]

    # Keep one representative per event in each ranking
    def unique_events(indices):

        seen = set()
        ranked = []

        for idx in indices:
            idx = int(idx)

            if idx < 0:
                continue

            event = documents[idx].metadata["event_id"]

            if event not in seen:
                seen.add(event)
                ranked.append((event, idx))

        return ranked

    dense_ranked = unique_events(dense_indices[0])
    sparse_ranked = unique_events(sparse_indices)

    # Reciprocal Rank Fusion
    fusion_scores = defaultdict(float)
    representatives = {}

    for ranking in [dense_ranked, sparse_ranked]:

        for rank, (event, idx) in enumerate(
            ranking[:50], start=1
        ):
            fusion_scores[event] += 1 / (rrf_k + rank)
            representatives.setdefault(event, idx)

    ranked_events = sorted(
        fusion_scores,
        key=fusion_scores.get,
        reverse=True
    )

    results = []

    for event in ranked_events[:top_k]:

        idx = representatives[event]
        doc = documents[idx]

        results.append({
            "score": round(fusion_scores[event], 6),
            "content": doc.page_content,
            "metadata": doc.metadata
        })

    return results


import numpy as np
import pandas as pd

line_to_index = {
    doc.metadata["line_id"]: i
    for i, doc in enumerate(documents)
}

def relevance_features(query):

    hybrid_results = hybrid_search(
        query,
        top_k=5
    )

    if not hybrid_results:
        return {
            "semantic_score": 0.0,
            "bm25_score": 0.0,
            "semantic_margin": 0.0,
            "event_id": None,
            "message": ""
        }

    first = hybrid_results[0]

    idx = line_to_index[
        first["metadata"]["line_id"]
    ]

    instruction = (
        "Represent this sentence for searching "
        "relevant passages: "
    )

    query_vector = embedding_model.encode(
        [instruction + query],
        normalize_embeddings=True,
        convert_to_numpy=True
    )[0]

    semantic_scores = embeddings @ query_vector

    keyword_scores = bm25.get_scores(
        tokenize(query)
    )

    event_scores = {}

    for i, score in enumerate(semantic_scores):

        event = documents[i].metadata["event_id"]

        event_scores[event] = max(
            event_scores.get(event, -1.0),
            float(score)
        )

    ranked_scores = sorted(
        event_scores.values(),
        reverse=True
    )

    margin = (
        ranked_scores[0] - ranked_scores[1]
        if len(ranked_scores) > 1
        else 0.0
    )

    return {
        "semantic_score": float(semantic_scores[idx]),
        "bm25_score": float(keyword_scores[idx]),
        "semantic_margin": float(margin),
        "event_id": first["metadata"]["event_id"],
        "message": first["content"]
    }

def relevance_gate(query):

    if not query or not query.strip():

        return {
            "supported": False,
            "reason": "Empty investigation query",
            "semantic_score": 0.0,
            "event_id": None
        }

    result = relevance_features(query)

    score = result["semantic_score"]

    threshold = relevance_config["threshold"]

    supported = (
        result["event_id"] is not None
        and score >= threshold
    )

    return {

        "supported": bool(supported),

        "semantic_score": round(float(score), 4),

        "bm25_score": round(
            float(result["bm25_score"]), 4
        ),

        "semantic_margin": round(
            float(result["semantic_margin"]), 4
        ),

        "event_id": result["event_id"],

        "threshold": threshold,

        "reason": (
            "Evidence passed relevance screening"
            if supported
            else "Insufficient relevant evidence"
        )
    }