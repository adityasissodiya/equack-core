%%COPY 1-95%%
% Named security properties (Section 2.3); the text cites them by name.
\newcommand{\prop}[1]{\textit{#1}}
%%COPY 99-184%%
\begin{abstract}
An offline device may apply a write before learning of a revocation. After reconnection, organizations sharing control must agree on which writes keep their effect. Attackers controlling timestamps, delivery, or a revoked key must not steer that outcome. EQuack reconciles authorization by replaying a signed, hash-linked log of writes, credentials from several issuers, grants, revocations, and trust evidence. A pinned configuration names keys that may grant, revoke, or publish trust evidence. Replay denies by default; revocations win. A write keeps its effect only if it causally follows a grant of a valid credential and every revocation affecting that grant causally follows the write; revocations do not affect grants that causally follow them. Issuers' status lists instead revoke credentials retroactively. Author-chosen timestamps affect decisions only through credential validity windows and configured keys' trust evidence; arrival order never does. Signed audit runs bind decisions to history and configuration.

We derive attack vectors from six security properties. In attack traces against a Rust prototype, backdated writes and future-dated re-grants lose their effect. In 500 random histories, reassigning timestamps within credential windows changed no decision; it changed decisions in 482 under a variant where timestamp order decides concurrent cases. On chains of up to 100{,}000 writes, replay with access checks, which skips the 7 in 16 writes unauthorized by design, took 95--99\% of the time of unchecked replay; on branching histories, both grew superlinearly. Persistent auditing added about 0.84\,ms per record. Credential validity windows still rely on author timestamps; replay cannot undo physical effects.
\end{abstract}
%%COPY 190-199%%
\section{Introduction}
\label{sec:introduction}

%%COPY 203-203%%

%%COPY 205-241%%
\caption{The offline authorization problem and \equack{}'s answer. Left: three cases in which a disconnected controller decides from the events it holds; the operator and a second administrator hold control keys, which may grant or revoke access. Each case ends in a question that the controller cannot answer locally. Right: after reconnection, every controller replays the same merged events under one rule and reaches the same answer for all three updates. A revocation \emph{has seen} an update if the update can be reached through the revocation's signed parent links; an honest controller names the newest events it holds as parents, so its new event has seen every event that it holds. Under a grant that the revocation overrides, an update keeps its effect only if the revocation has seen it, whatever its timestamp, and only a grant that has seen the revocation reopens access.}
\label{fig:offline-enforcement-problem}
\end{figure*}

A controller cannot wait for a connection that may not come, so it decides from the grants and revocations it holds, and its offline decisions are provisional. When controllers reconnect and merge what they recorded, the organizations that share control must agree on which writes keep their effect, and other parties must be able to check why. The same problem arises whenever independent organizations share control over a resource and must keep working when a connection fails, as in industrial Internet of Things deployments~\cite{MISTRY2020106382,liu2020fabriciot}, healthcare data sharing~\cite{HASSELGREN2020104040}, and cross-organizational data spaces~\cite{10.1145/3511899,DU2024101878}. In local-first software, each device keeps the primary copy of shared data and can work offline~\cite{kleppmann2019localfirst}, so access control cannot rely only on a central service.

Agreement alone, however, is not a security guarantee. Replicas can agree by processing all events in one deterministic order, with ties between concurrent events broken by timestamps that the events' authors choose. If that order also decided authorization, the author of a write could influence whether it survives a revocation: a revoked engineer could keep writing and stamp each write with a time before the revocation. Ordering rules are a known attack surface: in 2025, vulnerabilities in how the Matrix protocol resolves conflicting permission changes led it to revise that algorithm~\cite{matrix_hydra2025,nvd_cve_2025_49090}.

\equack{} therefore decides authorization from evidence that a write's author cannot fake. Each device runs a replica of a signed event log that records writes, credentials from several external issuers, grants, revocations, and \emph{trust evidence}: the issuers' public keys and their status lists of revoked credentials. A configuration that the stakeholders pin before deployment names the keys that may grant, revoke, or publish trust evidence; issuing a credential confers none of these rights. Each event names its parent events by hash in its signed header, so nobody can change these links afterwards. An event \emph{has seen} another event if the other event can be reached through these parent links.

Replay denies by default. A key that the configuration allows to grant makes a credential usable by citing it in a \emph{grant}. A write keeps its effect only if it has seen a grant of a \emph{valid} credential, one that an issuer key in the log verifies and that the issuer's status list does not revoke, and only if the credential's role, scope, and validity window match the write. A revocation names a subject, a role, and resource tags, and it overrides the matching grants. Under an overridden grant, a write keeps its effect only if the revocation has seen the write, whatever timestamp the write carries. A grant that has not seen the revocation is overridden too, so only a grant that has seen the revocation restores access. An issuer's status list acts differently: if it revokes a credential, no write keeps its effect under a grant of that credential, even one that the status-list update has seen. Timestamps still matter in two places: credential validity windows, and trust evidence, which only configured keys can publish and whose timestamps decide when issuer keys are active. Each audited replay records a signed \emph{audit run}: hash-chained records that name the digests of the history and the configuration and list every decision. \equack{} does not provide immediate global revocation during a partition, and replay cannot undo physical effects; applications that control physical processes still need separate safety measures.

Eventually Consistent Access Control (ECAC)~\cite{jacob2024eventuallyac}, p2panda-auth~\cite{p2panda_auth2025}, and Keyhive~\cite{keyhive2025} also make replicas converge on authorization over a causal history, and ECAC and p2panda-auth can give revocations precedence over concurrent actions. \equack{} adopts this precedence and decides it from causal links only. It differs mainly in its evidence: credentials from several external issuers, whose keys and status lists travel in the log; control rights pinned in a configuration; and signed audit runs. Section~\ref{sec:related} compares these and other systems.

\Needspace{5\baselineskip}
This paper specifies \equack{}'s replay rule and evaluates it against an explicit adversary. It contributes:
\begin{enumerate}
    \item \textit{An authorization rule for offline replicas with several credential issuers}
    (Sections~\ref{sec:problem-analysis}--\ref{sec:ecac-model}).
    Six security properties state what replay must provide. The rule combines a default-deny gate with revocations that win by causal evidence, not by timestamps.

    \item \textit{A property-driven threat analysis}
    (Section~\ref{sec:evaluation}).
    We negate each property, enumerate how an adversary's capabilities reach the negation, and check every resulting attack vector with an attack trace whose expected outcome follows from the rules.

    \item \textit{A Rust prototype and its evidence}
    (Sections~\ref{sec:ecac-model}--\ref{sec:evaluation}).
    The evidence comprises attack traces; random histories, on which the prototype is compared with a naive reference implementation that searches parent links and with an order-based variant of the rule, a control in which positions in the timestamp-based replay order decide concurrent cases; a three-replica partition; and measurements of replay and audit costs.
\end{enumerate}

Section~\ref{sec:problem-analysis} sets out who can do what, Section~\ref{sec:ecac-model} follows one update through the design, Section~\ref{sec:evaluation} analyzes attacks and costs, and Sections~\ref{sec:related}--\ref{sec:conclusion} cover related work, discussion, and conclusions. \ref{subsec:formal-model} gives the formal model and proof arguments.

\section{Setting and Trust Boundary}\label{sec:problem-analysis}

\subsection{Actors, Resources, and Control Rights}\label{subsec:system-model}

Replicas operated by several stakeholders share a log of events on common resources. Each device runs a replica, and replicas may be offline for long periods, as in edge and industrial systems. Each replica stores all events it has received and computes the application state by replaying them. We call this result the replica's \emph{state}.

A \emph{subject} is an actor, such as a person, service, or device, that holds credentials and requests changes; the factory's maintenance engineers are subjects. Independent \emph{issuers}, such as the companies that employ the engineers, sign time-bounded verifiable credentials (VCs) for subjects. A credential names the subject's key, a \emph{role}, which determines the permitted actions, a \emph{scope}, which is a set of resource tags, and a validity window. The \emph{author} of an event is the key that signs it; a subject is the author of its own writes. The author also assigns the event's hybrid logical clock (HLC) timestamp: a physical time in milliseconds, a logical counter, and a node identifier, compared in that order. No replica can check this timestamp, and replay does not compare it with the timestamps of the event's parents.

Resources are fields of shared objects. A write sets a register field, adds a set element, or removes a set element; these are the possible actions. A static tag table attaches resource tags to fields, and a role table lists the actions of each role. In the prototype, field \texttt{o.x} carries the tags \textit{hv} and \textit{confidential}, field \texttt{o.s} carries \textit{mech}, and the single role, \textit{editor}, permits all three actions. A resource without tags is not writable. \equack{} has no general policy language: there are no forbid rules or attribute conditions.

Authorization involves five kinds of signed events: writes (DATA), credentials (CRED), grants (GRANT), revocations (REVOKE), and trust evidence (TRUST), such as an issuer's public key or its status list of revoked credentials. Issuing a credential and granting access are separate acts. A credential lets its subject write only after a \emph{control key} cites it in a GRANT, and a control key can withdraw access with a REVOKE. Before deployment, the stakeholders agree out of band on a pinned authority configuration $\mathcal{A}$, a file that every replica loads. It lists the control keys, which we also call \emph{configured keys}, and gives each the rights in Table~\ref{tab:authority-rights}. A \emph{control event}, that is, a GRANT, REVOKE, or TRUST event, is \emph{accepted} only if its signature verifies and its author key holds the matching right. Control events that are not accepted stay in the log but change no decision in the default, enforced mode. An explicit legacy mode applies the writes of a history that contains no GRANT or REVOKE without authorization checks; we use it only for baselines without control events (Section~\ref{subsec:replay}). An empty configuration authorizes no control event.

%%COPY 522-539%%

Holding a credential gives no grant or revoke right, and registering an issuer gives it no administrative right. A key outside $\mathcal{A}$ cannot register or replace an issuer key, gain rights from an administrator credential that it signs for itself, or publish trust evidence. The configuration is part of the replay input: replicas with different configurations can compute different states, so audit runs record its digest (Section~\ref{subsec:audit}). The prototype has no delegation, control-key rotation, or protocol to change $\mathcal{A}$.

%%COPY 549-565%%

%%COPY 567-567%%

A replica may check a request against the evidence it holds before it records the event, but such offline decisions are provisional. The network may delay, reorder, duplicate, or temporarily drop messages, so a replica can apply a write whose evidence is valid locally but stale in the merged history, as Controller~B does in Figure~\ref{fig:offline-enforcement-problem}. Replay after synchronization decides whether the write keeps a lasting effect, and it does not rely on the local check.

\subsection{Assumptions and Adversary}\label{subsec:adversary}

The analysis rests on five assumptions:
\begin{enumerate}
    \item \textit{Offline operation.} Replicas may be disconnected for hours to days; designs that require continuous connectivity are excluded.
    \item \textit{Several issuers, one pinned configuration.} Several organizations issue credentials, and every replica uses the same configuration $\mathcal{A}$, agreed out of band before deployment. No single key needs to hold all rights.
    \item \textit{Trusted control and issuer keys.} The holders of configured keys and issuer keys use them in good faith, although they can make mistakes. Their private keys are not compromised.
    \item \textit{Eventual delivery.} Partitions are finite, and every well-formed event eventually reaches every correct replica, one that the adversary does not control, in any order.
    \item \textit{Untrusted subjects and timestamps.} An attacker may hold a subject's key, also after its revocation, and every author chooses its timestamps freely.
\end{enumerate}
Within these assumptions, the adversary may combine six capabilities:
%%COPY 645-652%%
The adversary cannot use the private keys of configured control keys or issuers, break the cryptographic primitives, or keep an event from ever reaching a correct replica. \equack{} gives no Byzantine guarantees for configured keys: a configured key that signs false trust evidence can change outcomes. Side channels, failures of cryptographic primitives, payload confidentiality, and metadata privacy are outside the scope of this paper. The assets are the integrity of the shared state, the correctness of authorization decisions, the integrity of the audit record, and the availability of replay.

\subsection{Security Properties}\label{subsec:conceptual-requirements}

Under these assumptions, replay must provide six properties. They are requirements on the design. Replicas have \emph{reconciled} once they hold the same events and have replayed them.

\begin{description}[style=unboxed]
    \item[\prop{Offline verifiability.}] A replica checks every event, credential, and piece of trust evidence against its own event set, without contacting an issuer or a server.
    \item[\prop{Authority binding.}] Only configured keys can grant, revoke, or publish issuer keys and status lists, and an issuer's evidence affects only that issuer's credentials. Holding or issuing a credential confers no such right.
    \item[\prop{Default deny.}] A write changes the state only if an accepted grant of a valid credential covers it.
    \item[\prop{Revocation safety.}] After reconciliation, a write has no effect under a grant that a revocation overrides unless that revocation had seen the write, whatever the write's timestamp or arrival time. A grant restores access only if it has seen the revocation. The property concerns digital state; physical effects need compensating controls in the application.
    \item[\prop{Agreement.}] Replicas that hold the same events and configuration compute the same decisions and state, whatever the delivery order.
    \item[\prop{Accountability.}] Signed audit runs record each decision together with digests of the history and configuration it used. A verifier who has obtained the digest of an audit chain's head out of band can detect changes to the records up to that head; a verifier who holds the same history can recheck the decisions by replay.
\end{description}
Section~\ref{sec:evaluation} tests five of these properties against the adversary. \prop{Offline verifiability} holds by construction, because replay uses only the replica's event set and its configuration.

\section{Following an Update Through \equack{}}
\label{sec:ecac-model}

Figure~\ref{fig:equack-user-journey} shows the path of an update, such as the engineer's parameter change in Figure~\ref{fig:offline-enforcement-problem}, from the request to the final shared state. This section explains the steps in the same order: how the update becomes a signed event and reaches other replicas, how replay checks the evidence for it, and how the result is recorded.

%%COPY 408-411%%
  \caption{The path of an update. Numbered boxes are steps, and arrows show their sequence. The device records the request as a signed event (steps 1--3); the ``earlier events seen'' are the event's causal parents. The event reaches other devices when they sync (4). Replay rebuilds the state and checks each event with default deny (5--6): an event that relies on revoked access or an expired credential, or that no grant can be shown to cover (``unclear''), is skipped; the figure calls it invalid. Only authorized events update the shared data, which conflict-free replicated data types (CRDTs) merge (7--8); a skipped event stays in the log but has no effect.}
  \label{fig:equack-user-journey}
\end{figure*}

\subsection{Signed Events and Causal History}\label{subsec:events}

The device records the update as a DATA event. Like every event, it has a header with the author's public key, an HLC timestamp, the payload, and the identifiers of its \emph{causal parents}: the events that its author chose to build on. An identifier is a hash of the event's header, and the author signs the identifier, so the parents are part of the signed evidence. The parent links make the log a directed acyclic graph (DAG). Before storing an event, a replica verifies its identifier and signature and rejects the event if either check fails; it does not yet check the author's rights.

An event \emph{has seen} another event if the other event can be reached from it through parent links, that is, if the other event is a causal ancestor. Events where neither has seen the other are \emph{concurrent}. The has-seen relation is evidence in the log. It is not a statement about wall-clock time, delivery order, or what the author knew: an author can name only existing events as parents, so an event has seen only events created before it; an author can leave out events it has received; and nobody can later make an existing event see a new one. An honest replica normally names its newest events, its heads, as parents, so its new event has seen every event that the replica holds. A timestamp, by contrast, is only a claim. \equack{} therefore decides authorization by the has-seen relation.

Merging takes the set union of signed events (Figure~\ref{fig:dag-setunion}). Set union is commutative, associative, and idempotent. Events with missing parents stay outside replay until those parents arrive. Replicas learn of new events by gossip, which advertises them, and fetch missing ones by anti-entropy (Figure~\ref{fig:gossip-sync}). These mechanisms affect when events arrive, not the result for replicas that hold the same events.

%%COPY 426-428%%
\caption{Merging by set union. Boxes are events: I1 trust evidence, C1 a credential, G1 a grant, R1 a revocation, W1 and W2 writes. Arrows point from an event to its parents. Each replica holds part of the log; the merge adds the missing events and does not rewrite existing ones.}
\label{fig:dag-setunion}
\end{figure}

%%COPY 433-435%%
\caption{Finding and fetching missing events. Top: replicas A--D hold different parts of the log (I1 trust evidence, C1 a credential, G1 a grant, R1 a revocation, W1 and W2 writes); arrows inside a replica point from an event to its parent, and dashed arrows are gossip messages that advertise the newest events (heads) or event identifiers (op IDs). Replica~D holds only I1 and C1; the box marked ``?'' stands for the later events it lacks, G1, R1, W1, and W2. Bottom: anti-entropy compares inventories, requests the missing events with their parents, and verifies them; staging holds an event until its parents arrive, and activation admits it to replay. These steps decide when a replica can use an event, not the replay result.}
\label{fig:gossip-sync}
\end{figure}

To compute a state, a replica must process the merged events in one sequence, the \emph{replay order}. Parents come first: replay repeatedly takes, among the events whose parents it has already taken, the one with the smallest HLC timestamp, and among equal timestamps the one with the smallest event identifier (Algorithm~\ref{alg:linearize} in \ref{subsec:formal-model}). Replay checks every event's signature again and skips an event that fails, or that has a parent missing from this order. Because authors choose their timestamps, \equack{} uses this order only where it cannot favor an attacker. It feeds authorized writes to conflict-free replicated data types (CRDTs): a multi-value register ($\mathrm{MVReg}$), which keeps all concurrent writes to a field, and an observed-remove set ($\mathrm{OR\text{-}Set}$). Their result is the same for every order that puts parents first. The order also resolves conflicts between trust events, which only configured keys can create (Section~\ref{subsec:credentials}). Whether a write is authorized does not depend on its position in this order, because replay first records which grants each event has seen and which revocations have seen it (Section~\ref{subsec:replay}). In sum, timestamps affect decisions in only two ways: a write's own timestamp is checked against its credential window (Section~\ref{subsec:policy}), and trust evidence uses its timestamps to activate and retire issuer keys, with the replay order settling its conflicts (Section~\ref{subsec:credentials}).

%%COPY 442-442%%

\subsection{Credentials and Trust Evidence}\label{subsec:credentials}\label{subsec:trustview}

\begin{sloppypar}
To decide a write, replay needs to know whether the credential behind it is valid. The prototype encodes a credential as a JSON Web Token in the style of the W3C VC data model~\cite{w3c_vc_2024}. The issuer signs the subject key, role, scope tags, validity window $[\mathrm{nbf},\mathrm{exp})$, and an optional status-list entry; $\mathrm{nbf}$ (not before) and $\mathrm{exp}$ (expiry) are physical times in milliseconds. A CRED event carries the credential in the log, and each replica checks it itself, without contacting the issuer.
\end{sloppypar}

A GRANT cites a credential, and it counts only if it is accepted, that is, if its author holds the grant right for the credential's issuer. Replay checks the signature of every control event again against the author key in its header, then the author's right in $\mathcal{A}$, the cited credential, and the parents.

Issuer keys and status lists enter the log as TRUST events. IssuerKey and IssuerKeyRevoke events register and retire an issuer key. StatusListChunk events carry parts of a status list, a versioned bitstring in which a set bit marks a credential as revoked. A TRUST event for issuer $V$ counts only if it is accepted, that is, if its author is a configured key with the trust right for $V$.

%%COPY 498-498%%
A credential is \emph{valid} if its signature verifies under the issuer key that replay selects and the selected status-list version does not mark it as revoked.

%%COPY 500-500%%

%%COPY 502-502%%

%%COPY 504-504%%

%%COPY 506-506%%

%%COPY 486-489%%
\caption{Checking a credential against the TrustView. Left: three TRUST events; arrows point from an event to its parent. I1 publishes issuer key $K_V$, and I2 and I3 are two versions of the same issuer's status list. Replay builds one TrustView snapshot from all accepted TRUST events, which the box lists; of the status list, only the highest complete version, I3, counts, so the entry from I2 has no effect. Right: checking credential C1; arrows show the processing steps, and dashed arrows are lookups in the TrustView. The JWT fields iss and kid name the issuer and its key, and nbf and exp bound the validity window. The extracted claims, abbreviated in the figure as subject and action, are the credential's subject, role, scope, and validity window. Because I3 marks C1 as revoked, every check of C1 rejects it, including checks for events that come before I3 in the replay order.}
\label{fig:vc-validation}
\end{figure*}

%%COPY 510-510%%

%%COPY 512-512%%

%%COPY 514-514%%

\subsection{When a Grant Covers a Write}\label{subsec:policy}

An accepted GRANT $g$ makes its credential usable by the credential's subject. Replay checks each write with a default-deny \emph{gate}: a write $w$ applies only if some accepted GRANT $g$ for its author, that is, one citing a valid credential whose subject is the author of $w$, \emph{covers} it. The first four conditions for coverage concern the grant and the write alone:
\begin{enumerate}
    \item $w$ has seen $g$;
    \item the credential's role permits the action of $w$;
    \item the credential's scope intersects the resource tags of $w$; and
    \item the physical time in the HLC timestamp of $w$ lies in the credential's validity window $[\mathrm{nbf}, \mathrm{exp})$.
\end{enumerate}
Section~\ref{subsec:revocation} adds a fifth condition for revocations. If no grant satisfies all conditions, replay skips $w$ and records the reason.

Condition~1 uses the has-seen relation, not time. A write that does not have the grant among its causal ancestors is denied, even if its timestamp is later than the grant's; this happens, for example, when the author writes before the grant reaches its replica. Conditions~2 and~3 apply the role and tag tables of Section~\ref{subsec:system-model}.

Only condition~4 depends on a timestamp, and the author chooses that timestamp. A subject can therefore place a write inside its credential's window by its timestamp alone, for example by backdating a write made after expiry. Section~\ref{subsec:revocation} shows how a revocation closes this gap, and Section~\ref{subsec:ordering-attacks} tests it.

\subsection{When a Revocation Overrides a Grant}\label{subsec:revocation}

An accepted REVOKE$(s,\rho,T)$ names a subject $s$, a role $\rho$, and a set of tags $T$. It \emph{overrides} every grant of subject $s$ with role $\rho$ whose credential scope intersects $T$, unless the grant has seen the REVOKE. It does so across issuers and for the whole scope of the grant, not only the tags in $T$. This can deny access outside the revoked tags. For example, a REVOKE for the tags $\{\textit{hv}\}$ also ends \textit{mech} write access under a grant with scope $\{\textit{hv},\textit{mech}\}$.

Coverage needs one more condition:
\begin{enumerate}[start=5]
    \item every accepted REVOKE that overrides $g$ has seen $w$.
\end{enumerate}
A write applies only if some grant for its author satisfies all five conditions.

Figure~\ref{fig:permission-epoch} shows the three cases that decide the outcome. A write in the REVOKE's causal past keeps its effect: R1 has seen W1, so W1 applies under G1. A write outside that past loses its effect under the overridden grant, whatever its timestamp: R1 has not seen W2, so W2 is skipped although its timestamp is earlier than R1's. A revoked subject therefore gains nothing by backdating. To keep its effect, a write would have to be in the causal past of the REVOKE, which the operator's signature fixes. Finally, a re-grant restores access only if it has seen the REVOKE. G2 has not seen R1, so R1 overrides it and W3 is skipped, even if G2 carries a later timestamp. G3 has seen R1, so W4 applies.

%%COPY 454-479%%
\caption{The three cases of the revocation rule, for one subject and role. Boxes are events: G1--G3 grants, R1 a revocation, and W1--W4 writes. Arrows point from an event to its parents, the events it has seen directly. R1 overrides the grants that have not seen it (G1 and G2), so a write keeps its effect only if R1 has seen it (W1) or if it relies on a grant that has seen R1 (W4). The dashed region marks G1's \emph{permission epoch}, the events that have seen G1 and that R1 has seen; here it holds only W1. Timestamps do not change these outcomes; only the credential window, checked separately, uses them.}
\label{fig:permission-epoch}
\end{figure}

Overriding acts on grants, not on subjects. A write that the REVOKE has not seen still applies if another grant for its author covers it: a grant that has seen the REVOKE, as for W4, or a grant whose role differs from the revoked role or whose scope does not intersect the revoked tags. We call the events that have seen a grant $g$ and that every REVOKE overriding $g$ has seen the \emph{permission epoch} of $g$; the writes that $g$ covers lie in it. The epoch is defined by the has-seen relation, so it can span several branches of the log; it is not a stretch of the replay order.

Honest writes that are concurrent with a REVOKE are removed too. We call this \emph{strong removal}. It is deliberate: a write that the REVOKE has not seen may come from a compromised key, so replay denies it. ECAC's prioritized revocations~\cite{jacob2024eventuallyac} and p2panda-auth's default resolver~\cite{p2panda_auth2025} make the same choice. Section~\ref{sec:discussion} discusses its cost.

An issuer can also withdraw a credential through its status list, and the two instruments reach different writes. The status list acts on the whole history, including writes that the status update has seen (Section~\ref{subsec:credentials}), whereas the operator's REVOKE spares the writes that it has seen and removes the subject's other writes under the overridden grants. A vendor that wants to stop a technician without voiding the technician's existing writes must therefore ask the operator, who should synchronize before revoking so that the REVOKE sees the writes to keep. These are prototype policy choices.

Revocation also closes the expiry gap of condition~4. A REVOKE issued at expiry cannot have seen a write created after it was signed, because its parents are fixed when it is signed. Under the grants it overrides, it therefore removes every such write, even one backdated into the window. A status-list update that revokes the credential removes such writes as well. Like any REVOKE, the REVOKE issued at expiry also removes the subject's honest writes that it has not seen, and a renewed grant restores access only if it has seen that REVOKE. A REVOKE issued later keeps the backdated writes that it has seen.

\subsection{Rebuilding the State}\label{subsec:replay}

Replay always starts from the initial state and processes the whole merged history in the replay order. It builds the TrustView, decides which control events are accepted, applies the gate to each write, and applies authorized writes to the data CRDTs (Section~\ref{subsec:events}). Figure~\ref{fig:graphical-abstract} shows this for two replicas that recorded events offline: after merging, both replay the same events and reach the same state. Writes that replay skips stay in the log but do not change the state.

%%COPY 401-403%%
  \caption{Two replicas reach the same state by merging and replaying. Boxes are events: I1 trust evidence, C1 a credential, G1 a grant, R1 a revocation, W1 and W2 writes. Black arrows point from an event to its parent; blue arrows lead from one stage to the next. (1)~Replicas A and B record events offline; together they hold the log of Figure~\ref{fig:dag-setunion}. (2)~Merging forms the union of their events. (3)~Each replica replays the union in the replay order (pos: position) and decides every write from the has-seen relation: R1 overrides G1 and has seen neither W1 nor W2, so both are skipped, although W1 precedes R1 in the replay order. (4)~Every replica that holds these events reaches the same result; skipped writes stay in the log but do not change the state.}
  \label{fig:graphical-abstract}
\end{figure*}

For conditions~1--5, the replay order serves only as a traversal that puts parents first. The prototype evaluates conditions~1 and~5 with two passes over the replay order. They record, for every event, the accepted grants it has seen and the accepted revocations that have seen it, as bitsets; unauthorized control events do not enter these sets. A write's decision therefore depends on the has-seen relation, the configuration, the TrustView, and, through condition~4, the write's timestamp, but not on where the write falls in the replay order. The inputs to a decision use time and order as follows; only the resolution of conflicting trust evidence depends on positions in the replay order:
\begin{itemize}
    \item conditions~1 and~5 use the has-seen relation, which the signed parent links fix;
    \item condition~4 compares the physical time in the write's HLC timestamp, which the write's author chooses, with the credential's window;
    \item issuer-key activity uses the key's declared start and end times and the HLC times of its IssuerKey and IssuerKeyRevoke events, all set by configured keys;
    \item conflicting trust evidence is resolved by positions in the replay order (Section~\ref{subsec:credentials});
    \item a credential's status depends on which list versions are complete in the replica's event set, not on the order in which their chunks arrived.
\end{itemize}

Replay never resumes from a saved state. After a merge, evidence that arrives after a checkpoint, such as a concurrent REVOKE or a new status-list version, can change decisions for events that precede the checkpoint in the replay order, wherever the new evidence falls in that order. A continuation from the checkpoint could then differ from full replay. The store therefore saves checkpoints only for reading the state, and every reconciliation replays the whole history (Section~\ref{subsec:performance} measures the cost).

%%COPY 591-591%%

\label{subsec:guarantees-overview}These rules give the following guarantees for replicas that share the configuration and the initial state, under the assumptions of Section~\ref{subsec:adversary}. Replay is deterministic, so replicas that hold the same events compute the same decisions and the same state, whatever the delivery order. In enforced mode, a write affects the state only if it passes the gate, and a write that an accepted REVOKE has not seen has no effect under any grant that the REVOKE overrides. Changing timestamps changes no decision as long as the resulting TrustView stays the same and no write's timestamp moves across the boundary of a credential window of one of its author's grants. \ref{subsec:main-theorems} states these guarantees as theorems with proof arguments. They do not make offline decisions final before the evidence arrives.

\subsection{Audit Runs}\label{subsec:audit}

%%COPY 599-599%%

%%COPY 601-601%%

Verification has two parts. Chain verification checks hash links, sequence numbers, and the signatures of the auditing replica. A verifier who has obtained the digest of the chain's head out of band, a \emph{pinned head}, can thereby detect modification, deletion, insertion, and reordering of the records up to that head; records after it are not protected. Semantic verification compares recorded runs with a replay of the current history under the current configuration. The chain alone does not show that a decision was correct; only this replay does.

%%COPY 605-605%%

%%COPY 607-607%%

Each run records every DATA decision in the whole history. Recording after each of $m$ reconciliations therefore costs the sum of the $m$ history sizes; the recording cadence is a deployment choice (Section~\ref{subsec:performance} measures the cost).

\section{Threat Analysis: Attacks on Offline Authorization}
\label{sec:evaluation}

This section asks what the adversary of Section~\ref{subsec:adversary} can achieve against the five properties that do not hold by construction, and what the defenses cost.

%%COPY 661-702%%

\subsection{Method: From Properties to Attack Vectors}\label{subsec:method}

We derive attack vectors directly from the properties, following the anti-goal method of van Lamsweerde~\cite{vanlamsweerde2004antigoals} and misuse cases~\cite{sindre2005misuse}:
\begin{enumerate}
    \item Negate each property to obtain an attacker goal. For \prop{Revocation safety}, the goal is a write that keeps its effect under an overridden grant although the REVOKE had not seen it. \prop{Offline verifiability} yields no goal, because it holds by construction.
    \item For each adversary capability (Section~\ref{subsec:adversary}), ask how it can reach each goal. This enumeration of capabilities against properties yields the vectors of Table~\ref{tab:attack-vectors}.
    \item For each vector, derive the expected outcome from the rules of Section~\ref{sec:ecac-model}. Check it with an \emph{attack trace}: a test that builds a history of signed events and compares every DATA decision with that expectation, not with observed output.
    \item Classify the outcome as \emph{prevented}, if the attacker goal is not reached once the replicas have reconciled; \emph{detected}, if audit verification (Section~\ref{subsec:audit}) reveals the attack; \emph{bounded}, where the effect is limited in time or extent; or \emph{not prevented}, which marks a residual risk, \emph{mitigated} if a later action can remove its effect.
\end{enumerate}
Finally, we map the vectors to STRIDE~\cite{shostack2014threat}, which enumerates threats per system component, to check for gaps (Section~\ref{subsec:residual}). STRIDE does not describe what an attacker can achieve by shaping a merged history, which is why it serves only as a cross-check. NIST SP~800-192~\cite{nist_sp800_192} separates the verification of an access-control model from the testing of its implementation; the attack traces test the implementation against outcomes derived from the rules.

\subsection{Tests and the Order-Based Variant}\label{subsec:evidence}

Each vector in Table~\ref{tab:attack-vectors} is checked by one or more attack traces, which run against the library and, where relevant, the command-line interface. A differential test complements them: a naive reference implementation of the gate, which searches parent links breadth-first, is compared with the prototype on random histories.

To show what the causal rule changes, the traces also evaluate an \emph{order-based variant} of the gate, which serves only as an experimental control. In this variant a grant opens and a revocation closes access at their positions in the replay order, so the replay order, and with it the authors' timestamps, decides concurrent cases. It is the rule of an earlier version of our prototype; we do not use it to represent ECAC or any other system.

%%COPY 659-659%%

\subsection{Timestamps and Parents}\label{subsec:ordering-attacks}

Every author chooses the timestamps and the parents of its events, so these attacks need no stolen key. They are also where the order-based variant fails.

\paragraph*{\textbf{\textit{Backdating after a revocation}}}
A subject writes three times, and the operator's REVOKE names the last of these writes as a parent. The subject then writes 20 more times, building on the events it held before the REVOKE, so that none of these writes has seen the REVOKE, and gives them timestamps earlier than the REVOKE's; five of them even predate the subject's first write. None of these writes is in the REVOKE's causal past, which the operator's signature fixes, so replay removes them all and keeps the three writes that the REVOKE had seen. The order-based variant applies the backdated writes, because they come before the REVOKE in the replay order.

\paragraph*{\textbf{\textit{Future-dated re-grant}}}
A second administrator with a grant right re-grants the subject concurrently with the operator's REVOKE and stamps the grant far in the future, so it comes after the REVOKE in the replay order. Because the re-grant has not seen the REVOKE, the REVOKE overrides it: writes that have seen only this grant are removed, and so are writes that have seen both the grant and the REVOKE. A grant that has seen the REVOKE does reopen access. Under the order-based variant, the future-dated grant reopens access.

\paragraph*{\textbf{\textit{Writing before the grant}}}
A subject writes before its grant reaches it but stamps the write after the grant. Condition~1 denies the write, because the write has not seen the grant; its timestamp plays no part.

%%COPY 717-718%%
All assigned timestamps lie inside the credential windows, so these histories test the causal conditions, not expiry.

\paragraph*{\textbf{\textit{Expiry: the remaining timestamp dependence}}}
Among the conditions for coverage, only the credential window depends on a timestamp, and no replica can check it. The trace confirms the gap of Section~\ref{subsec:policy}: a subject whose credential has expired stamps a new write inside the window, and replay applies it. A REVOKE issued at expiry removes the write, because it has not seen the write. A status-list update that revokes the credential also removes it, together with all of the credential's earlier writes, honest ones included (Section~\ref{subsec:revocation}).

\subsection{Network and Partition Attacks}\label{subsec:partition}

%%COPY 725-726%%

%%COPY 728-729%%

%%COPY 731-746%%

\subsection{Attacks on Authority, Trust Evidence, and Audit}\label{subsec:authority-attacks}

\paragraph*{\textbf{\textit{Control rights}}}
A control event counts only if its author holds the matching right. A re-grant that has seen a REVOKE therefore reopens access only if its author holds the grant right, and a REVOKE by a key without the revoke right changes nothing. The configured key's REVOKE removes the subject's writes that it has not seen, across issuers and for the whole scope. Changing only the configuration changes outcomes as the rules predict: with an empty configuration, the grant is ignored and all writes are skipped; without the revoke right, the revocation is ignored and all writes apply.

\paragraph*{\textbf{\textit{Trust evidence}}}
Trust evidence counts only if its author holds the trust right for the issuer, and status lists are keyed by issuer. No key without that right can register an issuer key, self-certify an administrator credential, or change another issuer's credential status, and a GRANT that cites a credential of an unknown issuer covers nothing. Eight further tests insert conflicting trust evidence in eight delivery orders each and check the selected key or list version and every decision. Each of seven deliberate mutations of the conflict rules makes at least one of these tests fail.

\paragraph*{\textbf{\textit{Checkpoints}}}
Every public replay path, including the command-line option that names a checkpoint, returns the full-replay digest, so a REVOKE or status list that arrives after a checkpoint cannot be missed (Section~\ref{subsec:replay}).

%%COPY 759-760%%

\subsection{Residual Risks}\label{subsec:residual}

%%COPY 764-772%%

\subsection{Cost of the Defenses}\label{subsec:performance}

%%COPY 776-776%%

%%COPY 778-779%%

%%COPY 781-781%%

%%COPY 783-799%%

%%COPY 801-801%%

%%COPY 317-364%%

\paragraph*{\textbf{\textit{Persistent audit}}}
The audit workload is a chain of the two-issuer workload with 1{,}024 writes: 576 apply and 448 are skipped. We alternated five fresh processes without audit and five with a persistent audit log. Each audited run used a new directory and the store's audit writer, which synchronizes each record to disk and rewrites its index; an append error fails the run. Each run wrote 1{,}027 records (RunStart, 1{,}024 decisions, Checkpoint, RunEnd) in 433{,}179 bytes. Median replay time rose from 38.6 to 902.1\,ms, about 23 times as long. In this configuration, audited replay therefore took about 0.84\,ms and 422 bytes more per record. The added time includes signing, synchronization, and index rewriting, which we did not time separately. After timing, the chain verified, the record count matched, and replay-based verification reported the run as verified. Because each run records the whole history, audit storage grows with every run.

%%COPY 806-807%%

\section{Related Work}\label{sec:related}

\label{subsec:gap-analysis}%%COPY 309-309%%

\label{subsec:mechanism-comparison}The closest work combines offline operation with deterministic authorization reconciliation: ECAC~\cite{jacob2024eventuallyac}, p2panda-auth~\cite{p2panda_auth2025}, and Keyhive~\cite{keyhive2025}. They represent authority through groups, capabilities, or power levels. \equack{} instead uses credentials signed by several external issuers as the evidence for grants. It carries issuer keys and per-issuer status lists in the log, pins control rights in a configuration, and binds audit runs to the replayed history. Table~\ref{tab:closest-systems} compares these systems and Matrix from their primary sources. ``Not addressed'' means that the source does not describe the feature, not that the system cannot provide it.

Existing work already provides replay filtering, deterministic authorization over a causal history, and precedence for revocations. ECAC defines a deterministic execution order with authorization checks and can prioritize revocations. p2panda-auth removes the concurrent actions of removed members by default. In \equack{}, causal links alone decide this precedence, so the timestamps that order concurrent events cannot change which writes a revocation removes.

%%COPY 368-368%%

%%COPY 370-371%%

%%COPY 373-373%%

%%COPY 375-375%%

%%COPY 377-377%%

%%COPY 809-823%%

\section{Conclusion}
\label{sec:conclusion}

Replicas that decide offline can agree afterwards on which writes keep their effect without letting the authors' timestamps decide whether a write came before a revocation. \equack{} achieves this by deciding revocations from causal evidence: under an overridden grant, a write keeps its effect only if the revocation had seen it, and only a grant that has seen the revocation reopens access. In the attack traces, backdated writes, future-dated re-grants, forged trust evidence, and unauthorized control events lost their effect, audit tampering up to a pinned head was detected, and replicas with the same events reached the same state in every tested delivery order. The order-based variant, by contrast, let timestamps change decisions.

The answer covers the digital state under the stated assumptions. Offline decisions stay provisional until the revocation evidence arrives, and replay cannot undo physical effects. A REVOKE also removes the revoked subject's honest writes that it has not seen. Credential validity windows still rely on author timestamps, audit records after the pinned head are unprotected, configured keys are trusted, and flooding remains possible. Every reconciliation replays the whole history and every audit run records it again; on branching histories, replay time grew superlinearly. The measurements come from one host, synthetic workloads, and simulated transport.

%%COPY 832-1049%%
