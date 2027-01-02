\* SPDX-License-Identifier: Apache-2.0
\* Copyright (c) 2026 Praxis Contributors

------------------------------ MODULE Session ------------------------------
(* How requests in one PPE session load and save security labels today.      *)
(*                                                                          *)
(* Each request runs the steps below, and steps of different requests may    *)
(* interleave in any order:                                                  *)
(*   request phase:  Start, Load, Decide, Save, Send                         *)
(*   response phase: Answer, LoadAgain, SaveAgain                            *)
(* README.md maps each step to the code it stands for.                       *)
EXTENDS FiniteSets

CONSTANTS
  Requests,         \* the requests of one session
  Replicas,         \* the proxies that may serve them
  SharedStore,      \* TRUE: one store. FALSE: one in-memory store per replica
  HoldsResponse,    \* TRUE: the client waits until response labels are saved
  Expires,          \* TRUE: the store may drop the session at any time
  SavesBeforeSend,  \* FALSE is a broken version
  StopsOnFailure    \* FALSE is a broken version

VARIABLES
  at,         \* the step each request has reached
  replica,    \* the replica that serves each request
  earns,      \* which phases of each request add a label
  store,      \* the labels in each store
  seen,       \* the labels each request-phase decision was made on
  sent,       \* the requests that the backend received
  delivered,  \* the requests whose response the client received
  \* History, read only by the rules:
  saved,        \* every label ever saved
  savedAtStart, \* `saved` when the request started
  owedAtStart,  \* labels of the responses the client had when the request started
  savedAtSend,  \* `saved` when the request was sent
  waitingAtSend \* requests sent earlier whose response could still add a label

vars == <<at, replica, earns, store, seen, sent, delivered,
          saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

Label(r, phase) == <<r, phase>>
Earned(r, phase) == IF phase \in earns[r] THEN {Label(r, phase)} ELSE {}
StoreOf(r) == IF SharedStore THEN CHOOSE x \in Replicas : TRUE ELSE replica[r]
Of(r) == {Label(r, "request"), Label(r, "response")}

Init ==
  /\ at = [r \in Requests |-> "new"]
  /\ replica \in [Requests -> Replicas]
  /\ earns \in [Requests -> SUBSET {"request", "response"}]
  /\ store = [x \in Replicas |-> {}]
  /\ seen = [r \in Requests |-> {}]
  /\ sent = {}
  /\ delivered = {}
  /\ saved = {}
  /\ savedAtStart = [r \in Requests |-> {}]
  /\ owedAtStart = [r \in Requests |-> {}]
  /\ savedAtSend = [r \in Requests |-> {}]
  /\ waitingAtSend = [r \in Requests |-> {}]

Goto(r, step) == at' = [at EXCEPT ![r] = step]

Store(r, phase) ==
  /\ store' = [store EXCEPT ![StoreOf(r)] = @ \union Earned(r, phase)]
  /\ saved' = saved \union Earned(r, phase)

Start(r) ==
  /\ at[r] = "new"
  /\ Goto(r, "started")
  /\ savedAtStart' = [savedAtStart EXCEPT ![r] = saved]
  /\ owedAtStart' = [owedAtStart EXCEPT ![r] =
       UNION {Earned(o, "request") \union Earned(o, "response") : o \in delivered}]
  /\ UNCHANGED <<replica, earns, store, seen, sent, delivered, saved, savedAtSend, waitingAtSend>>

Load(r) ==
  /\ at[r] = "started"
  /\ seen' = [seen EXCEPT ![r] = store[StoreOf(r)]]
  /\ Goto(r, "loaded")
  /\ UNCHANGED <<replica, earns, store, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

\* The policy allows or denies. New labels are saved in both cases.
Decide(r) ==
  /\ at[r] = "loaded"
  /\ \/ Goto(r, IF SavesBeforeSend THEN "allowed" ELSE "ready")
     \/ Goto(r, "denied")
  /\ UNCHANGED <<replica, earns, store, seen, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

Save(r) ==
  /\ at[r] \in {"allowed", "denied"}
  /\ Store(r, "request")
  /\ Goto(r, IF at[r] = "allowed" THEN "ready" ELSE "stopped")
  /\ UNCHANGED <<replica, earns, seen, sent, delivered, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

\* Nothing is written, and the request is denied. No labels means no write to fail.
SaveFails(r) ==
  /\ at[r] \in {"allowed", "denied"}
  /\ Earned(r, "request") # {}
  /\ Goto(r, IF at[r] = "allowed" /\ ~StopsOnFailure THEN "ready" ELSE "stopped")
  /\ UNCHANGED <<replica, earns, store, seen, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

Send(r) ==
  /\ at[r] = "ready"
  /\ sent' = sent \union {r}
  /\ savedAtSend' = [savedAtSend EXCEPT ![r] = saved]
  /\ waitingAtSend' = [waitingAtSend EXCEPT ![r] =
       {o \in sent : at[o] \in {"sent", "answered", "loaded again"} /\ "response" \in earns[o]}]
  /\ Goto(r, "sent")
  /\ UNCHANGED <<replica, earns, store, seen, delivered, saved, savedAtStart, owedAtStart>>

\* A streamed response reaches the client before the response phase runs.
Answer(r) ==
  /\ at[r] = "sent"
  /\ delivered' = IF HoldsResponse THEN delivered ELSE delivered \union {r}
  \* The broken version saves the request's labels only now.
  /\ IF SavesBeforeSend THEN UNCHANGED <<store, saved>> ELSE Store(r, "request")
  /\ Goto(r, "answered")
  /\ UNCHANGED <<replica, earns, seen, sent, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

LoadAgain(r) ==
  /\ at[r] = "answered"
  /\ Goto(r, "loaded again")
  /\ UNCHANGED <<replica, earns, store, seen, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

SaveAgain(r) ==
  /\ at[r] = "loaded again"
  /\ Store(r, "response")
  /\ Goto(r, "finished")
  /\ delivered' = delivered \union {r}
  /\ UNCHANGED <<replica, earns, seen, sent, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

\* The response is withheld if it is still held.
SaveAgainFails(r) ==
  /\ at[r] = "loaded again"
  /\ Earned(r, "response") # {}
  /\ Goto(r, "stopped")
  /\ delivered' = IF StopsOnFailure THEN delivered ELSE delivered \union {r}
  /\ UNCHANGED <<replica, earns, store, seen, sent, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

\* The proxy crashes or the client disconnects. In-memory stores survive this:
\* losing one with its process is the same as `Expire`.
Crash(r) ==
  /\ at[r] \notin {"new", "finished", "stopped"}
  /\ Goto(r, "stopped")
  /\ UNCHANGED <<replica, earns, store, seen, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

Expire ==
  /\ Expires
  /\ \E x \in Replicas : store[x] # {} /\ store' = [store EXCEPT ![x] = {}]
  /\ UNCHANGED <<at, replica, earns, seen, sent, delivered, saved, savedAtStart, owedAtStart, savedAtSend, waitingAtSend>>

Next ==
  \/ Expire
  \/ \E r \in Requests :
       \/ Start(r) \/ Load(r) \/ Decide(r) \/ Save(r) \/ SaveFails(r) \/ Send(r)
       \/ Answer(r) \/ LoadAgain(r) \/ SaveAgain(r) \/ SaveAgainFails(r) \/ Crash(r)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* The rules. Each looks at the requests that the backend received.         *)

\* Rule 0. After the client has a response, its next request is decided on that
\* response's labels.
SeesReceivedResponses == \A r \in sent : owedAtStart[r] \subseteq seen[r]

\* Rule 1. A decision sees every label saved before its request started.
SeesEarlierSaves == \A r \in sent : savedAtStart[r] \subseteq seen[r]

\* Rule 2. When a request is sent, its decision had seen every label that other
\* requests have saved by then.
NothingNewAtSend == \A r \in sent : (savedAtSend[r] \ Of(r)) \subseteq seen[r]

\* Rule 3. No request is sent while the response to another could still add a label.
NoneWaitingAtSend == \A r \in sent : waitingAtSend[r] = {}

\* A request's own labels are saved before it is sent, and a held response's
\* labels before it is delivered. So a failed save stops the call.
SavedFirst ==
  /\ \A r \in sent : Earned(r, "request") \subseteq saved
  /\ HoldsResponse => \A r \in delivered : Earned(r, "response") \subseteq saved
=============================================================================
