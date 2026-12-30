// Formal Quint concurrency model for Latis Track 3 distributed fleet task leasing,
// strictly monotonic fencing tokens, shared budget reservation conservation, crash recovery,
// and deployment-observation ordering.
module FleetConcurrency {
  pure val TASKS: Set[str] = Set("repo-a/w1", "repo-b/w1")
  pure val WORKERS: Set[str] = Set("worker-1", "worker-2")
  pure val MAX_REPOS: int = 2
  pure val MAX_STEPS: int = 3
  pure val MAX_PRS: int = 1
  pure val DEFAULT_TTL: int = 3

  // Two requests of any one shape exceed just one limit (PRs, steps, or repos).
  // Reservations and actual usage are chosen independently.
  pure val costs = Set(
    { repos: 1, steps: 1, prs: 1 },
    { repos: 0, steps: 2, prs: 0 },
    { repos: 2, steps: 1, prs: 0 }
  )

  type LeaseRecord = {
    owner: str,
    token: int,
    expiresAt: int,
    resRepos: int,
    resSteps: int,
    resPRs: int
  }

  type ClaimRecord = {
    task: str,
    owner: str,
    token: int
  }

  pure def mapWithout(m: str -> LeaseRecord, k: str): str -> LeaseRecord =
    m.keys().exclude(Set(k)).mapBy(x => m.get(x))

  var clock: int
  var nextFencingToken: int
  var leases: str -> LeaseRecord
  var activeClaims: Set[ClaimRecord]
  var maxIssuedPerTask: str -> int
  var usedRepos: int
  var usedSteps: int
  var usedPRs: int
  var committedToken: str -> int
  var commitTime: str -> int
  var observedAt: str -> int
  var runtimeVerified: Set[str]

  def isExpired(l: LeaseRecord): bool = l.expiresAt <= clock

  def activeLeaseKeys: Set[str] =
    leases.keys().filter(t => not(isExpired(leases.get(t))))

  def activeLeases = activeLeaseKeys.mapBy(t => leases.get(t))
  def unexpiredClaims = activeClaims.filter(c => c.task.in(activeLeaseKeys))

  def reservedRepos: int =
    activeLeaseKeys.fold(0, (acc, t) => acc + leases.get(t).resRepos)

  def reservedSteps: int =
    activeLeaseKeys.fold(0, (acc, t) => acc + leases.get(t).resSteps)

  def reservedPRs: int =
    activeLeaseKeys.fold(0, (acc, t) => acc + leases.get(t).resPRs)

  action init = all {
    // Zero means no commit yet. A task can complete at the initial instant.
    clock' = 1,
    nextFencingToken' = 0,
    leases' = Map(),
    activeClaims' = Set(),
    maxIssuedPerTask' = TASKS.mapBy(_ => 0),
    usedRepos' = 0,
    usedSteps' = 0,
    usedPRs' = 0,
    committedToken' = TASKS.mapBy(_ => 0),
    commitTime' = TASKS.mapBy(_ => 0),
    observedAt' = TASKS.mapBy(_ => 0),
    runtimeVerified' = Set(),
  }

  // Like ClaimTask, reap every expired lease only when all guards succeed.
  action claim(t: str, w: str, ttl: int, rRepos: int, rSteps: int, rPRs: int): bool = all {
    t.in(TASKS),
    w.in(WORKERS),
    ttl > 0,
    rRepos >= 0,
    rSteps >= 0,
    rPRs >= 0,
    not(t.in(activeLeaseKeys)),
    usedRepos + reservedRepos + rRepos <= MAX_REPOS,
    usedSteps + reservedSteps + rSteps <= MAX_STEPS,
    usedPRs + reservedPRs + rPRs <= MAX_PRS,
    val newToken = nextFencingToken + 1
    val newLease = {
      owner: w,
      token: newToken,
      expiresAt: clock + ttl,
      resRepos: rRepos,
      resSteps: rSteps,
      resPRs: rPRs
    }
    all {
      newToken > maxIssuedPerTask.get(t),
      nextFencingToken' = newToken,
      maxIssuedPerTask' = maxIssuedPerTask.put(t, newToken),
      leases' = activeLeases.put(t, newLease),
      activeClaims' = unexpiredClaims.union(Set({ task: t, owner: w, token: newToken })),
      clock' = clock,
      usedRepos' = usedRepos,
      usedSteps' = usedSteps,
      usedPRs' = usedPRs,
      committedToken' = committedToken,
      commitTime' = commitTime,
      observedAt' = observedAt,
      runtimeVerified' = runtimeVerified,
    }
  }

  // Renew requires matching owner, exact current fencing token, and unexpired lease.
  action renew(t: str, w: str, tok: int, ttl: int): bool = all {
    t.in(leases.keys()),
    ttl > 0,
    val cur = leases.get(t)
    all {
      not(isExpired(cur)),
      cur.owner == w,
      cur.token == tok,
      tok > 0,
      leases' = leases.put(t, { ...cur, expiresAt: clock + ttl }),
      clock' = clock,
      nextFencingToken' = nextFencingToken,
      maxIssuedPerTask' = maxIssuedPerTask,
      activeClaims' = activeClaims,
      usedRepos' = usedRepos,
      usedSteps' = usedSteps,
      usedPRs' = usedPRs,
      committedToken' = committedToken,
      commitTime' = commitTime,
      observedAt' = observedAt,
      runtimeVerified' = runtimeVerified,
    }
  }

  // Reconcile/complete enforces strict monotonic fencing: stale, expired, or mismatched
  // tokens fail closed; accepted results release reservations and commit actual usage
  // (which may exceed reserved counters whenever remaining active budget fits).
  action reconcile(t: str, w: str, tok: int, cRepos: int, cSteps: int, cPRs: int): bool = all {
    t.in(leases.keys()),
    cRepos >= 0,
    cSteps >= 0,
    cPRs >= 0,
    val cur = leases.get(t)
    val otherRepos = reservedRepos - cur.resRepos
    val otherSteps = reservedSteps - cur.resSteps
    val otherPRs = reservedPRs - cur.resPRs
    all {
      not(isExpired(cur)),
      cur.owner == w,
      tok > 0,
      tok == cur.token,
      tok == maxIssuedPerTask.get(t),
      tok >= committedToken.get(t),
      usedRepos + otherRepos + cRepos <= MAX_REPOS,
      usedSteps + otherSteps + cSteps <= MAX_STEPS,
      usedPRs + otherPRs + cPRs <= MAX_PRS,
      // ReconcileTaskResult reaps expired siblings and records the supplied time.
      leases' = mapWithout(activeLeases, t),
      activeClaims' = unexpiredClaims.filter(c => c.task != t),
      usedRepos' = usedRepos + cRepos,
      usedSteps' = usedSteps + cSteps,
      usedPRs' = usedPRs + cPRs,
      committedToken' = committedToken.put(t, tok),
      commitTime' = commitTime.put(t, clock),
      clock' = clock,
      nextFencingToken' = nextFencingToken,
      maxIssuedPerTask' = maxIssuedPerTask,
      observedAt' = observedAt,
      runtimeVerified' = runtimeVerified.exclude(Set(t)),
    }
  }

  // Release drops an unexpired lease matching owner and exact current fencing token
  // without committing usage; expired leases fail closed and require reap.
  action release(t: str, w: str, tok: int): bool = all {
    t.in(leases.keys()),
    val cur = leases.get(t)
    all {
      not(isExpired(cur)),
      cur.owner == w,
      cur.token == tok,
      tok > 0,
      leases' = mapWithout(leases, t),
      activeClaims' = activeClaims.filter(c => c.task != t),
      clock' = clock,
      nextFencingToken' = nextFencingToken,
      maxIssuedPerTask' = maxIssuedPerTask,
      usedRepos' = usedRepos,
      usedSteps' = usedSteps,
      usedPRs' = usedPRs,
      committedToken' = committedToken,
      commitTime' = commitTime,
      observedAt' = observedAt,
      runtimeVerified' = runtimeVerified,
    }
  }

  // Reap removes an expired lease and releases its reservation without lowering
  // nextFencingToken or maxIssuedPerTask.
  action reap(t: str): bool = all {
    t.in(leases.keys()),
    isExpired(leases.get(t)),
    leases' = mapWithout(leases, t),
    activeClaims' = activeClaims.filter(c => c.task != t),
    clock' = clock,
    nextFencingToken' = nextFencingToken,
    maxIssuedPerTask' = maxIssuedPerTask,
    usedRepos' = usedRepos,
    usedSteps' = usedSteps,
    usedPRs' = usedPRs,
    committedToken' = committedToken,
    commitTime' = commitTime,
    observedAt' = observedAt,
    runtimeVerified' = runtimeVerified,
  }

  // Worker crash/recovery advances time past lease expiry while preserving monotonic
  // nextFencingToken, maxIssuedPerTask, and committed usage across checkpoint reload.
  action crashAndRecover(t: str): bool = all {
    t.in(leases.keys()),
    val cur = leases.get(t)
    val recoveredClock = if (cur.expiresAt > clock) cur.expiresAt else clock + 1
    all {
      clock' = recoveredClock,
      leases' = mapWithout(leases, t),
      activeClaims' = activeClaims.filter(c => c.task != t),
      nextFencingToken' = nextFencingToken,
      maxIssuedPerTask' = maxIssuedPerTask,
      usedRepos' = usedRepos,
      usedSteps' = usedSteps,
      usedPRs' = usedPRs,
      committedToken' = committedToken,
      commitTime' = commitTime,
      observedAt' = observedAt,
      runtimeVerified' = runtimeVerified,
    }
  }

  // Advance logical time.
  action tick: bool = all {
    clock' = clock + 1,
    nextFencingToken' = nextFencingToken,
    maxIssuedPerTask' = maxIssuedPerTask,
    leases' = leases,
    activeClaims' = activeClaims,
    usedRepos' = usedRepos,
    usedSteps' = usedSteps,
    usedPRs' = usedPRs,
    committedToken' = committedToken,
    commitTime' = commitTime,
    observedAt' = observedAt,
    runtimeVerified' = runtimeVerified,
  }

  // Deployment-observation ordering: a stale observation (obsTime < commitTime[t]) or a
  // future observation (obsTime > clock) never transitions task t to runtime_verified.
  // Wall-clock maxAge expiration, sub-second duration granularity, vantage/HEAD bindings,
  // and observation digest checks remain outside this logical-clock Quint abstraction
  // (enforced in internal/fleet/rollout.go and formal/policy_invariants.smt2 Proof 10a).
  action observeDeployment(t: str, obsTime: int): bool = all {
    t.in(TASKS),
    commitTime.get(t) > 0,
    obsTime >= commitTime.get(t),
    obsTime <= clock,
    observedAt' = observedAt.put(t, obsTime),
    runtimeVerified' = runtimeVerified.union(Set(t)),
    clock' = clock,
    nextFencingToken' = nextFencingToken,
    maxIssuedPerTask' = maxIssuedPerTask,
    leases' = leases,
    activeClaims' = activeClaims,
    usedRepos' = usedRepos,
    usedSteps' = usedSteps,
    usedPRs' = usedPRs,
    committedToken' = committedToken,
    commitTime' = commitTime,
  }

  def tokenChoices: Set[int] =
    Set(0, 1, 2, 3, 4, nextFencingToken).union(leases.keys().map(k => leases.get(k).token))

  action step = any {
    nondet t = TASKS.oneOf()
    nondet w = WORKERS.oneOf()
    nondet r = costs.oneOf()
    claim(t, w, DEFAULT_TTL, r.repos, r.steps, r.prs),
    nondet t = TASKS.oneOf()
    nondet w = WORKERS.oneOf()
    nondet tok = tokenChoices.oneOf()
    renew(t, w, tok, DEFAULT_TTL),
    nondet t = TASKS.oneOf()
    nondet w = WORKERS.oneOf()
    nondet tok = tokenChoices.oneOf()
    nondet c = costs.oneOf()
    reconcile(t, w, tok, c.repos, c.steps, c.prs),
    nondet t = TASKS.oneOf()
    nondet w = WORKERS.oneOf()
    nondet tok = tokenChoices.oneOf()
    release(t, w, tok),
    nondet t = TASKS.oneOf()
    reap(t),
    nondet t = TASKS.oneOf()
    crashAndRecover(t),
    tick,
    nondet t = TASKS.oneOf()
    nondet obsTime = 0.to(clock + 1).oneOf()
    observeDeployment(t, obsTime),
  }

  // TLC explores all successors through the first expiry and two issued tokens,
  // including the boundary transitions (e.g. reclaim with token 3).
  action boundedStep = all {
    clock <= 1 + DEFAULT_TTL,
    nextFencingToken <= 2,
    step,
  }

  // Mutual exclusion: no two distinct claims in activeClaims may own the same task simultaneously.
  invariant mutualExclusionInv =
    activeClaims.forall(c1 =>
      activeClaims.forall(c2 =>
        (c1.task == c2.task) implies (c1.owner == c2.owner and c1.token == c2.token)
      )
    )

  // Strictly monotonic fencing tokens: historical maxIssuedPerTask and committedToken
  // remain bounded by nextFencingToken even after all leases are released, active leases
  // match their task's high-water mark, and distinct active claims never share a token.
  invariant fencingMonotonicInv = and {
    nextFencingToken >= 0,
    TASKS.forall(t =>
      maxIssuedPerTask.get(t) >= 0 and
      maxIssuedPerTask.get(t) <= nextFencingToken and
      committedToken.get(t) >= 0 and
      committedToken.get(t) <= maxIssuedPerTask.get(t)
    ),
    leases.keys().forall(t =>
      leases.get(t).token > 0 and leases.get(t).token == maxIssuedPerTask.get(t)
    ),
    activeClaims.forall(c1 =>
      activeClaims.forall(c2 =>
        (c1.token == c2.token) implies (c1.task == c2.task and c1.owner == c2.owner)
      )
    ),
  }

  // Shared budget conservation: committed usage plus active reservations never exceed limits.
  invariant budgetConservationInv = and {
    usedRepos >= 0,
    usedSteps >= 0,
    usedPRs >= 0,
    usedRepos + reservedRepos <= MAX_REPOS,
    usedSteps + reservedSteps <= MAX_STEPS,
    usedPRs + reservedPRs <= MAX_PRS,
  }

  // Deployment-observation ordering: stale or future observations never transition to runtime_verified.
  invariant deploymentObservationOrderingInv =
    runtimeVerified.forall(t =>
      commitTime.get(t) > 0 and observedAt.get(t) >= commitTime.get(t) and observedAt.get(t) <= clock
    )

  // Crash recovery soundness: active leases and high-water marks never regress behind committed tokens.
  invariant crashRecoveryPreservesFencingInv =
    TASKS.forall(t =>
      nextFencingToken >= committedToken.get(t) and
      maxIssuedPerTask.get(t) >= committedToken.get(t) and
      (t.in(leases.keys()) implies leases.get(t).token >= committedToken.get(t))
    )

  invariant safetyInv = and {
    mutualExclusionInv,
    fencingMonotonicInv,
    budgetConservationInv,
    deploymentObservationOrderingInv,
    crashRecoveryPreservesFencingInv,
  }

  // Check the stored records too. Ignoring expired reservations in a sum
  // would hide a failure to remove a sibling's lease or claim.
  run claimReapsExpiredTest = init
    .then(claim("repo-a/w1", "worker-1", 1, 1, 1, 0))
    .then(claim("repo-b/w1", "worker-2", 1, 1, 1, 0))
    .then(tick)
    .then(claim("repo-a/w1", "worker-2", 1, 1, 1, 0))
    .expect(and {
      leases.keys() == Set("repo-a/w1"),
      activeClaims == Set({ task: "repo-a/w1", owner: "worker-2", token: 3 }),
    })

  run reconcileReapsExpiredTest = init
    .then(claim("repo-a/w1", "worker-1", 1, 1, 1, 0))
    .then(claim("repo-b/w1", "worker-2", 2, 1, 1, 0))
    .then(tick)
    .then(reconcile("repo-b/w1", "worker-2", 2, 1, 1, 0))
    .expect(leases == Map() and activeClaims == Set() and clock == 2 and commitTime.get("repo-b/w1") == 2)
}
