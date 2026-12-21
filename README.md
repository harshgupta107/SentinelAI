# SentinelAI

Investigate Blue Gene/L logs with BGE embeddings, BM25, reciprocal rank fusion and a LangGraph supervisor powered by 4-bit Qwen2.5-1.5B-Instruct. All recovery actions are in-memory simulations.

## System architecture

The local application investigates historical Blue Gene/L logs. The [public demo](https://harshgupta107.github.io/SentinelAI/) uses fictional records and runs in the browser. It does not connect to the local backend.

```mermaid
flowchart TD
    UI["Gradio dashboard /ui"] --> Gate{"Relevant to the logs?"}
    API["FastAPI POST /investigate"] --> Gate
    Gate -->|No| Stop["Return insufficient evidence"]
    Gate -->|Yes| Agent["LangGraph investigation"]
    Agent <--> DB[("SQLite incident memory")]
    Agent <--> Tools["Log investigation tools"]
    Logs[("BGL log sample")] --> Tools
    Agent <--> Model["Local Qwen2.5-1.5B-Instruct"]
    Agent --> Report["Verified statistics and technical analysis"]
    Report --> Review{"Operator approves a supported action?"}
    Review -->|Yes| Sim["Simulate recovery"]
    Review -->|No| Skip["Take no action"]
```

[FastAPI](api.py) and [Gradio](dashboard.py) share the investigation workflow. The dashboard offers optional recovery simulations for supported incidents. No action changes a real server.

## Agent workflow

The [LangGraph workflow](workflow.py) first recalls similar incidents. Inside the investigation, the supervisor can search logs, examine severity, inspect a node or check a timeline.

```mermaid
flowchart TD
    Memory["Recall up to three prior incidents"] --> Supervisor{"Choose next step"}
    Supervisor -->|Use tool| Execute["Run investigation tool"]
    Execute -->|Continue| Supervisor
    Execute -->|Limit reached| Draft["Draft report"]
    Supervisor -->|Finish| Draft
    Draft --> Verify{"Check evidence"}
    Verify -->|No verified facts| Halt["Return insufficient evidence"]
    Verify -->|Missing tools| Recover["Attempt missing tool calls"]
    Verify -->|Complete| Correct["Build report from verified facts"]
    Recover --> Correct
    Correct --> Store[("Save incident in SQLite")]
```

Recovering missing tool results is an internal investigation step. The separate recovery simulation requires a human decision. Python computes counts and timestamps from the logs. [Qwen](llm.py) suggests explanations and checks. If the analysis fails [validation](evidence.py) twice, the report falls back to verified facts.

## Hybrid RAG pipeline

The [retrieval module](retrieval.py) screens questions for relevance before investigation. When the agent calls `search_logs`, two searches rank candidate events in parallel branches of the diagram.

```mermaid
flowchart TD
    Q["Expand query with technical terms"] --> Dense["BGE query embedding"]
    Q --> Sparse["Tokenize query"]
    Dense --> FAISS["FAISS semantic ranking"]
    Sparse --> BM["BM25 keyword ranking"]
    FAISS --> D["Keep first match per event ID"]
    BM --> S["Keep first positive match per event ID"]
    D --> Fuse["Reciprocal rank fusion"]
    S --> Fuse
    Fuse --> Top["Return up to five distinct events"]
    Top --> Agent["Supervisor inspects candidate evidence"]
```

Each ranking contributes `1 / (60 + rank)` to an event's score. Grouping by event ID keeps repeated messages from filling the shortlist.

**Example.** A question about memory translation can retrieve E55, a data TLB interrupt. The sample contains 60 fatal E55 records on one node. E55 takes one place in the shortlist, while verification counts all 60 records. The logs alone do not establish a hardware failure.

## Start locally

Use Python 3.11 on Linux or WSL2 with a CUDA-enabled NVIDIA GPU. The original notebook used a T4. For Docker with GPU support and Compose supporting gpus, run:

    docker compose up --build

Alternatively, in a fresh Python virtual environment with GPU support:

    python -m pip install -r requirements.txt
    python -m uvicorn api:app --host 127.0.0.1 --port 8000

First start downloads the public [Loghub BGL sample](https://github.com/logpai/loghub/tree/master/BGL) and model weights. Check upstream usage terms before redistributing. To supply the CSV locally put BGL_2k.log_structured.csv at data/BGL.csv. The SQLite history lives in data/memory. Keep one worker. The API and dashboard are unauthenticated and intended for loopback use only.

Open http://127.0.0.1:8000/ui/ and ask “Investigate kernel data TLB interrupts”. Check the event and nodes before using Recovery Center. E55 supports simulated containment and E33 supports simulated reconnection. Use http://127.0.0.1:8000/docs for GET /health, GET /incidents and POST /investigate with {"question":"Investigate kernel data TLB interrupts"}. Requests can take minutes.

## Verify

    python -m unittest -v test_evidence

These offline checks need only Python. For a GPU smoke test, check E55 against 60 fatal records on one known node and E33 against three fatal records on three nodes. Confirm an unsupported request produces no new incident. Inspect agent history for missing tools.

## Evidence and limitations

retrieval.py builds the index and applies a provisional 0.65 semantic screen. workflow.py handles tool selection, evidence checks, retries and storage. evidence.py contains simulation and validation rules. The directory check filters candidates for explicit chdir questions. Generic questions can still match multiple causes. The gate cannot guarantee that a reformulated search returns the correct event. Generated explanations are hypotheses. Digit checks do not verify meaning.

The original 60-query development run measured hybrid Hit@1 76.67%, Hit@5 93.33%, MRR@5 0.8303. Reranking reduced MRR to 0.8117. The threshold rejected 20/20 development negatives and missed four supported queries. These are notebook results, not independent validation of this package.

## Report checks

Run python -m unittest test_reports test_evidence. After downloading the dataset run python check_reports.py to inject malformed output into the reporting stage. All 120 groups preserved all 2,000 timeline rows. Median fallback and formatting time was 0.041 ms per group excluding retrieval and generation.

Run python benchmark.py for 16 new retrieval and rejection cases. Independent retrieval scores are pending.
