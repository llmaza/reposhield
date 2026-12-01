"""LLM fallback for ambiguous neural-NER candidates (runs on the GPU host).

    python llm_runner.py adjudicate <candidates.jsonl> <decisions.jsonl> [model]

Each candidate is a span with ~300 chars of context. The model answers YES/NO to "is this a private person or
private organization that must be removed before sharing?". We read p(YES) from the next-token logits of a
single forward pass (no sampling), so cost = one batched prefill per candidate.
Depends only on torch + transformers so the file can be copied to the GPU host on its own.
"""

from __future__ import annotations

import json
import sys
import time

PROMPT = (
    "You review source-code repositories before they are licensed to a third party.\n"
    "File: {path}\nSnippet (the candidate is wrapped in [[ ]]):\n```\n{ctx}\n```\n"
    "The candidate [[{text}]] was flagged as a possible {kind}.\n"
    "Answer YES if it identifies a real private individual or a private organization (customer, employee, "
    "company) that must be removed before sharing. Answer NO if it is a UI string, code identifier, generic "
    "phrase, product or book title, a famous public figure or published author, or an open-source contributor "
    "credited for attribution.\nAnswer with exactly one word: YES or NO."
)
KIND = {"PERSON": "person name", "ORG": "organization name"}


def make_candidates(spans, by_path, out_path: str, window: int = 150) -> int:
    with open(out_path, "w") as fh:
        for i, s in enumerate(spans):
            t = by_path[s.file].text
            left = t[max(0, s.start - window):s.start]
            right = t[s.end:s.end + window]
            fh.write(json.dumps({"id": i, "file": s.file, "start": s.start, "end": s.end,
                                 "prompt": PROMPT.format(path=s.file, ctx=f"{left}[[{s.text}]]{right}",
                                                         text=s.text, kind=KIND.get(s.label, s.label.lower()))}) + "\n")
    return len(spans)


def adjudicate(cands_path: str, out_path: str, model_name: str = "Qwen/Qwen2.5-Coder-7B-Instruct", batch: int = 24) -> None:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_name)
    tok.padding_side = "left"
    model = AutoModelForCausalLM.from_pretrained(model_name, torch_dtype=torch.bfloat16).to("cuda")
    model.eval()
    yes_id = tok.encode("YES", add_special_tokens=False)[0]
    no_id = tok.encode("NO", add_special_tokens=False)[0]
    cands = [json.loads(line) for line in open(cands_path)]
    t0 = time.time()
    n_tok = 0
    with open(out_path, "w") as fh, torch.inference_mode():
        for i in range(0, len(cands), batch):
            part = cands[i:i + batch]
            texts = [tok.apply_chat_template([{"role": "user", "content": c["prompt"]}], tokenize=False,
                                             add_generation_prompt=True) for c in part]
            enc = tok(texts, return_tensors="pt", padding=True).to("cuda")
            n_tok += int(enc["attention_mask"].sum())
            logits = model(**enc).logits[:, -1, :].float()
            pair = torch.stack([logits[:, yes_id], logits[:, no_id]], dim=1).softmax(dim=1)[:, 0]
            for c, p in zip(part, pair.tolist()):
                fh.write(json.dumps({"id": c["id"], "file": c["file"], "start": c["start"], "end": c["end"],
                                     "p_yes": round(p, 4)}) + "\n")
    dt = time.time() - t0
    print(json.dumps({"candidates": len(cands), "seconds": round(dt, 1), "prompt_tokens": n_tok,
                      "device": torch.cuda.get_device_name(0), "model": model_name,
                      "peak_mem_gb": round(torch.cuda.max_memory_allocated() / 1e9, 1)}))


def generate(prompts_path: str, out_path: str, model_name: str = "Qwen/Qwen2.5-Coder-7B-Instruct",
             n: int = 5, temperature: float = 0.7, max_new_tokens: int = 1800, seed: int = 0) -> None:
    """Sample n completions per prompt (coding-agent evaluation). Same seed for every variant."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    tok = AutoTokenizer.from_pretrained(model_name)
    tok.padding_side = "left"
    model = AutoModelForCausalLM.from_pretrained(model_name, torch_dtype=torch.bfloat16).to("cuda").eval()
    rows = [json.loads(line) for line in open(prompts_path)]
    t0, n_out = time.time(), 0
    with open(out_path, "w") as fh, torch.inference_mode():
        for r in rows:
            text = tok.apply_chat_template([{"role": "user", "content": r["prompt"]}], tokenize=False,
                                           add_generation_prompt=True)
            enc = tok([text] * n, return_tensors="pt").to("cuda")
            torch.manual_seed(seed)
            out = model.generate(**enc, do_sample=True, temperature=temperature, top_p=0.95,
                                 max_new_tokens=max_new_tokens, pad_token_id=tok.eos_token_id)
            for k in range(n):
                comp = tok.decode(out[k, enc["input_ids"].shape[1]:], skip_special_tokens=True)
                n_out += int((out[k, enc["input_ids"].shape[1]:] != tok.eos_token_id).sum())
                fh.write(json.dumps({"key": r["key"], "sample": k, "completion": comp}) + "\n")
    print(json.dumps({"prompts": len(rows), "samples_per_prompt": n, "seconds": round(time.time() - t0, 1),
                      "generated_tokens": n_out, "model": model_name, "temperature": temperature}))


if __name__ == "__main__":
    if sys.argv[1] == "adjudicate":
        adjudicate(sys.argv[2], sys.argv[3], *(sys.argv[4:5] or []))
    elif sys.argv[1] == "generate":
        generate(sys.argv[2], sys.argv[3])
