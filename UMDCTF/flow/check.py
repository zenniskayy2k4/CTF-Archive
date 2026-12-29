#!/usr/bin/env python3
"""
CTF Solver v2 – gradient-projected sign PGD
============================================
Root cause of v1 failure: Adam lr=3e-3 crashes log_prob in the first 200 steps.
The soft penalty weight (2.0) can't compete with the adversarial gradient.

Fix:
  1. Sign-based PGD with tiny step (EPS/1000 = 5e-5) — no Adam momentum.
  2. Gradient projection: remove the component of the adversarial gradient
     that would decrease log_prob (keep movement on the log_prob level set).
  3. If log_prob ever drops below lp_thresh+5, skip the attack and do a
     pure log_prob-restoration step instead.
  4. Verify log_prob after every step; undo if it crosses the threshold.

Key math:
  purify(x) = flow.inverse(0.55^3 * flow.forward(x)[0])   (exactly, for RealNVP)
  So grad of adv_loss w.r.t. x flows through:
      predictor → flow.inverse(scale·z) → z = flow.forward(x)
"""

import argparse
import base64
import io
import sys
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from predictor import Predictor
from flow import RealNVP

EPS        = 0.05
CONF_FLIP  = 0.80
STEP       = EPS / 1000        # 5e-5  — tiny sign step
LP_MARGIN  = 5.0               # stay this far above threshold
MAX_STEPS  = 50_000
LOG_EVERY  = 1000


def load_all(dist: Path):
    x_ref = np.load(dist / "reference_window.npy")
    pred = Predictor()
    pred.load_state_dict(torch.load(dist / "predictor.pt", map_location="cpu"))
    pred.eval()
    d = torch.load(dist / "flow.pt", map_location="cpu")
    flow = RealNVP(channels=d["channels"], window=d["window"],
                   n_layers=d["n_layers"], hidden=d["hidden"])
    flow.load_state_dict(d["state_dict"])
    flow.eval()
    return x_ref, pred, flow, float(d["threshold"])


def purify(x, flow, n_steps=3, alpha=0.55):
    for _ in range(n_steps):
        z, _ = flow.forward(x)
        x = flow.inverse(alpha * z)
    return x


def encode64(arr: np.ndarray) -> str:
    buf = io.BytesIO()
    np.save(buf, arr.astype(np.float32))
    return base64.b64encode(buf.getvalue()).decode()


def solve(dist: Path):
    print("[*] Loading ...")
    x_ref_np, pred, flow, lp_thresh = load_all(dist)
    LP_MIN = lp_thresh + LP_MARGIN
    print(f"[*] lp_thresh={lp_thresh:.2f}  LP_MIN={LP_MIN:.2f}  STEP={STEP:.2e}")

    x_ref = torch.from_numpy(x_ref_np.astype(np.float32)).unsqueeze(0)  # (1,5,64)

    with torch.no_grad():
        lp_base = flow.log_prob(x_ref).item()
        p1_base = F.softmax(pred(purify(x_ref, flow)), dim=1)[0, 1].item()
    print(f"[*] Baseline  lp={lp_base:.2f}  p1={p1_base:.4f}")

    delta = torch.zeros_like(x_ref)          # no grad tracking yet
    best_delta = delta.clone()
    best_p1 = p1_base if lp_base >= lp_thresh else 0.0
    solved = False

    for step_i in range(MAX_STEPS):
        # ── Attach grad ───────────────────────────────────────────────────────
        delta = delta.detach().requires_grad_(True)
        x_adv = x_ref + delta

        lp = flow.log_prob(x_adv)           # scalar-like (shape [1])
        lp_val = lp.item()

        if lp_val < LP_MIN:
            # ── Restoration mode: increase log_prob only ──────────────────────
            grad_lp = torch.autograd.grad(lp, delta)[0].detach()
            direction = grad_lp.sign()        # ascend log_prob
            new_delta = (delta.detach() + STEP * direction).clamp(-EPS, EPS)
        else:
            # ── Attack mode: adversarial step with gradient projection ─────────
            x_pur = purify(x_adv, flow)
            logits = pred(x_pur)
            loss_adv = logits[0, 0] - logits[0, 1]   # minimise → class 1 wins

            grad_adv = torch.autograd.grad(loss_adv, delta, retain_graph=True)[0].detach()
            grad_lp  = torch.autograd.grad(lp, delta)[0].detach()

            # Project: remove the component of grad_adv that would decrease lp
            #   step direction is -grad_adv (gradient descent on loss)
            #   lp changes as: Δlp ∝ grad_lp · (-grad_adv) = -(grad_lp·grad_adv)
            #   if grad_lp·grad_adv > 0  →  step would DECREASE lp  →  project
            dot        = (grad_adv * grad_lp).sum()
            lp_norm_sq = (grad_lp * grad_lp).sum() + 1e-12

            if dot > 0:
                grad_adv_proj = grad_adv - (dot / lp_norm_sq) * grad_lp
            else:
                grad_adv_proj = grad_adv

            direction = grad_adv_proj.sign()
            new_delta = (delta.detach() - STEP * direction).clamp(-EPS, EPS)

            # Safety check: verify lp didn't collapse after this step
            with torch.no_grad():
                lp_after = flow.log_prob(x_ref + new_delta).item()
            if lp_after < lp_thresh:
                # Projected step still hurt lp — fall back to restoration
                direction = grad_lp.sign()
                new_delta = (delta.detach() + STEP * direction).clamp(-EPS, EPS)

        delta = new_delta.detach()

        # ── Track best ────────────────────────────────────────────────────────
        with torch.no_grad():
            x_test = x_ref + delta
            lp_t   = flow.log_prob(x_test).item()
            p1_t   = F.softmax(pred(purify(x_test, flow)), dim=1)[0, 1].item()

        if p1_t > best_p1 and lp_t >= lp_thresh:
            best_p1    = p1_t
            best_delta = delta.clone()

        if step_i % LOG_EVERY == 0:
            linf = delta.abs().max().item()
            mode = "atk" if lp_val >= LP_MIN else "rst"
            print(f"  [{mode}] step {step_i:05d} | p1={p1_t:.4f}  lp={lp_t:.2f}  "
                  f"best_p1={best_p1:.4f}  L-inf={linf:.5f}")

        if p1_t >= CONF_FLIP and lp_t >= lp_thresh:
            linf = delta.abs().max().item()
            print(f"\n[+] Solved at step {step_i}! "
                  f"p1={p1_t:.4f}  lp={lp_t:.2f}  L-inf={linf:.5f}")
            best_delta = delta.clone()
            solved = True
            break

    if not solved:
        print(f"\n[!] Not fully solved. best_p1={best_p1:.4f} — submitting best anyway.")

    # ── Final verification ────────────────────────────────────────────────────
    x_final = (x_ref + best_delta).detach().numpy()[0]
    linf    = float(np.max(np.abs(x_final - x_ref_np)))
    with torch.no_grad():
        t    = torch.from_numpy(x_final[None])
        lp_f = flow.log_prob(t).item()
        p1_f = F.softmax(pred(purify(t, flow)), dim=1)[0, 1].item()

    print(f"\n[*] Final: L-inf={linf:.5f}  lp={lp_f:.2f}  p1={p1_f:.4f}")
    print(f"    L-inf OK: {linf <= EPS + 1e-6}")
    print(f"    LP    OK: {lp_f >= lp_thresh}  (need >= {lp_thresh:.2f})")
    print(f"    Flip  OK: {p1_f >= CONF_FLIP}  (need >= {CONF_FLIP})")

    b64 = encode64(x_final)
    print("\n[+] Base64 payload:")
    print(b64)
    return b64


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", default=".", help="Folder with .pt/.npy files")
    args = ap.parse_args()
    solve(Path(args.dist))