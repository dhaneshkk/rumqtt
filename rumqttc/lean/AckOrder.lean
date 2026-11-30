/-!
# In-order manual acknowledgements (rumqttc `ack_order.rs`)

MQTT requires PUBACK / PUBREC to be sent in the order the PUBLISH packets arrived
([MQTT-4.6.0-2], [MQTT-4.6.0-3]). With manual acks the application may acknowledge in any
order, so `AckOrder` keeps the arrival order (`pending`) and the acks that are ready but
still held. Releasing an ack pops the longest ready prefix of `pending`.

This file models that queue and proves, in Lean 4 core (no Mathlib, no `sorry`):

1. `drain_append`        : draining splits `pending` into released ++ remaining.
2. `drain_released_ready`: everything released was acknowledged by the application.
3. `drain_blocked`       : draining stops only at an ack that is not ready yet.
4. `release_inv` / `releases_inv` : across any sequence of application acks, the bytes
   on the wire followed by the still-pending pkids are exactly the arrival order.
5. `releases_prefix`     : so the acks sent are always a prefix of the arrival order —
   never reordered, never invented, never duplicated.
6. `release_complete`    : once every pending pkid has been acked, nothing is held back.

Outside the model: pkids not registered with `expect` pass straight through (the
broker never sent that PUBLISH, so no order constraint applies), and a DUP retransmission
keeps its original position (`expect` ignores pkids already pending).
-/

namespace AckOrder

/-- Pop the longest prefix of `pending` whose acks are ready. -/
def drain (ready : Nat → Bool) : List Nat → List Nat × List Nat
  | [] => ([], [])
  | p :: ps =>
    if ready p then
      (p :: (drain ready ps).1, (drain ready ps).2)
    else
      ([], p :: ps)

theorem drain_append (ready : Nat → Bool) :
    ∀ p : List Nat, (drain ready p).1 ++ (drain ready p).2 = p
  | [] => rfl
  | x :: xs => by
    have ih := drain_append ready xs
    by_cases h : ready x = true
    · simp only [drain, h, if_true, List.cons_append, ih]
    · simp only [drain, h]
      rfl

theorem drain_released_ready (ready : Nat → Bool) :
    ∀ (p : List Nat) (x : Nat), x ∈ (drain ready p).1 → ready x = true
  | [], x, hx => by simp [drain] at hx
  | y :: ys, x, hx => by
    by_cases h : ready y = true
    · simp only [drain, h, if_true] at hx
      cases hx with
      | head => exact h
      | tail _ hmem => exact drain_released_ready ready ys x hmem
    · simp [drain, h] at hx

/-- Draining stops only in front of an ack the application has not released yet. -/
theorem drain_blocked (ready : Nat → Bool) :
    ∀ (p : List Nat) (y : Nat) (ys : List Nat),
      (drain ready p).2 = y :: ys → ready y = false
  | [], y, ys, h => by simp [drain] at h
  | z :: zs, y, ys, h => by
    by_cases hz : ready z = true
    · simp only [drain, hz, if_true] at h
      exact drain_blocked ready zs y ys h
    · simp only [drain, hz] at h
      have hzy : z = y := (List.cons.inj h).1
      subst hzy
      cases hr : ready z with
      | false => rfl
      | true => exact absurd hr hz

theorem drain_all_ready (ready : Nat → Bool) :
    ∀ p : List Nat, (∀ x, x ∈ p → ready x = true) → (drain ready p).2 = []
  | [], _ => rfl
  | x :: xs, h => by
    have hx : ready x = true := h x (List.Mem.head xs)
    have hxs : ∀ y, y ∈ xs → ready y = true := fun y hy => h y (List.Mem.tail x hy)
    simp only [drain, hx, if_true]
    exact drain_all_ready ready xs hxs

/-- Queue state: acks already written (`out`), arrival order still waiting (`pending`),
and pkids the application has acknowledged (`acked`). -/
structure St where
  out : List Nat
  pending : List Nat
  acked : List Nat

/-- The application acknowledges `k`; the ready prefix is written to the network. -/
def release (s : St) (k : Nat) : St :=
  { out := s.out ++ (drain (fun x => decide (x ∈ k :: s.acked)) s.pending).1
    pending := (drain (fun x => decide (x ∈ k :: s.acked)) s.pending).2
    acked := k :: s.acked }

theorem release_inv (s : St) (k : Nat) (arrival : List Nat)
    (h : s.out ++ s.pending = arrival) :
    (release s k).out ++ (release s k).pending = arrival := by
  simp only [release, List.append_assoc, drain_append]
  exact h

/-- Any sequence of application acks, applied in order. -/
def releases (s : St) : List Nat → St
  | [] => s
  | k :: ks => releases (release s k) ks

theorem releases_inv :
    ∀ (ks : List Nat) (s : St) (arrival : List Nat),
      s.out ++ s.pending = arrival →
      (releases s ks).out ++ (releases s ks).pending = arrival
  | [], _, _, h => h
  | k :: ks, s, arrival, h => releases_inv ks (release s k) arrival (release_inv s k arrival h)

/-- Starting from the arrival order, the acks on the wire are always a prefix of it. -/
theorem releases_prefix (arrival ks : List Nat) :
    ∃ rest, (releases ⟨[], arrival, []⟩ ks).out ++ rest = arrival :=
  ⟨_, releases_inv ks ⟨[], arrival, []⟩ arrival (List.nil_append arrival)⟩

/-- When the last outstanding ack arrives, every held ack is released. -/
theorem release_complete (s : St) (k : Nat)
    (h : ∀ x, x ∈ s.pending → x ∈ k :: s.acked) :
    (release s k).pending = [] := by
  simp only [release]
  apply drain_all_ready
  intro x hx
  exact decide_eq_true (h x hx)

/-- Sanity check on the scenario from the Rust tests: arrivals 1,2,3 acked as 3,1,2. -/
example : (releases ⟨[], [1, 2, 3], []⟩ [3]).out = [] := by decide
example : (releases ⟨[], [1, 2, 3], []⟩ [3, 1]).out = [1] := by decide
example : (releases ⟨[], [1, 2, 3], []⟩ [3, 1, 2]).out = [1, 2, 3] := by decide

end AckOrder

#print axioms AckOrder.drain_append
#print axioms AckOrder.drain_released_ready
#print axioms AckOrder.drain_blocked
#print axioms AckOrder.releases_inv
#print axioms AckOrder.releases_prefix
#print axioms AckOrder.release_complete
