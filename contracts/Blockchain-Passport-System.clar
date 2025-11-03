(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_PASSPORT_NOT_FOUND (err u101))
(define-constant ERR_PASSPORT_EXPIRED (err u102))
(define-constant ERR_PASSPORT_REVOKED (err u103))
(define-constant ERR_INVALID_ISSUER (err u104))
(define-constant ERR_PASSPORT_EXISTS (err u105))
(define-constant ERR_INVALID_EXPIRY (err u106))
(define-constant ERR_INVALID_TRAVEL_ENTRY (err u107))
(define-constant ERR_BORDER_AGENT_UNAUTHORIZED (err u108))
(define-constant ERR_DUPLICATE_ENTRY (err u109))

(define-constant ERR_RENEWAL_NOT_ELIGIBLE (err u110))
(define-constant ERR_PASSPORT_NOT_RENEWABLE (err u111))

(define-constant ERR_CONTACT_NOT_FOUND (err u200))
(define-constant ERR_CONTACT_EXISTS (err u201))
(define-constant ERR_MAX_CONTACTS_REACHED (err u202))
(define-constant ERR_INVALID_CONTACT_DATA (err u203))

(define-constant ERR_FLAG_NOT_FOUND (err u400))
(define-constant ERR_FLAG_EXISTS (err u401))
(define-constant ERR_INVALID_SEVERITY (err u402))
(define-constant ERR_FLAG_RESOLVED (err u403))

(define-map authorized-issuers principal bool)

(define-map passports
  { holder: principal }
  {
    passport-id: (string-ascii 50),
    full-name: (string-ascii 100),
    nationality: (string-ascii 50),
    date-of-birth: (string-ascii 10),
    issued-at: uint,
    expires-at: uint,
    issuer: principal,
    is-revoked: bool
  }
)

(define-map visas
  { holder: principal, country: (string-ascii 50) }
  {
    visa-id: (string-ascii 50),
    visa-type: (string-ascii 30),
    issued-at: uint,
    expires-at: uint,
    issuer: principal,
    is-revoked: bool,
    entry-allowed: bool
  }
)

(define-map passport-counter principal uint)
(define-map visa-counter principal uint)

(define-data-var total-passports uint u0)
(define-data-var total-visas uint u0)

(define-public (authorize-issuer (issuer principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (ok (map-set authorized-issuers issuer true))
  )
)

(define-public (revoke-issuer (issuer principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (ok (map-delete authorized-issuers issuer))
  )
)

(define-public (issue-passport 
  (holder principal)
  (passport-id (string-ascii 50))
  (full-name (string-ascii 100))
  (nationality (string-ascii 50))
  (date-of-birth (string-ascii 10))
  (validity-years uint)
)
  (let
    (
      (current-time stacks-block-height)
      (expiry-time (+ current-time (* validity-years u31536000)))
    )
    (asserts! (default-to false (map-get? authorized-issuers tx-sender)) ERR_INVALID_ISSUER)
    (asserts! (is-none (map-get? passports { holder: holder })) ERR_PASSPORT_EXISTS)
    (asserts! (> validity-years u0) ERR_INVALID_EXPIRY)
    (map-set passports
      { holder: holder }
      {
        passport-id: passport-id,
        full-name: full-name,
        nationality: nationality,
        date-of-birth: date-of-birth,
        issued-at: current-time,
        expires-at: expiry-time,
        issuer: tx-sender,
        is-revoked: false
      }
    )
    (map-set passport-counter tx-sender (+ (default-to u0 (map-get? passport-counter tx-sender)) u1))
    (var-set total-passports (+ (var-get total-passports) u1))
    (ok passport-id)
  )
)
(define-public (issue-visa
  (holder principal)
  (country (string-ascii 50))
  (visa-id (string-ascii 50))
  (visa-type (string-ascii 30))
  (validity-days uint)
)
  (let
    (
      (current-time stacks-block-height)
      (expiry-time (+ current-time (* validity-days u86400)))
      (passport-data (map-get? passports { holder: holder }))
    )
    (asserts! (default-to false (map-get? authorized-issuers tx-sender)) ERR_INVALID_ISSUER)
    (asserts! (is-some passport-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (> validity-days u0) ERR_INVALID_EXPIRY)
    (asserts! (not (get is-revoked (unwrap-panic passport-data))) ERR_PASSPORT_REVOKED)
    (asserts! (> (get expires-at (unwrap-panic passport-data)) current-time) ERR_PASSPORT_EXPIRED)
    (map-set visas
      { holder: holder, country: country }
      {
        visa-id: visa-id,
        visa-type: visa-type,
        issued-at: current-time,
        expires-at: expiry-time,
        issuer: tx-sender,
        is-revoked: false,
        entry-allowed: true
      }
    )
    (map-set visa-counter tx-sender (+ (default-to u0 (map-get? visa-counter tx-sender)) u1))
    (var-set total-visas (+ (var-get total-visas) u1))
    (ok visa-id)
  )
)
(define-public (revoke-passport (holder principal))
  (let
    (
      (passport-data (map-get? passports { holder: holder }))
    )
    (asserts! (is-some passport-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender CONTRACT_OWNER)
      (is-eq tx-sender (get issuer (unwrap-panic passport-data)))
    ) ERR_UNAUTHORIZED)
    (map-set passports
      { holder: holder }
      (merge (unwrap-panic passport-data) { is-revoked: true })
    )
    (ok true)
  )
)

(define-public (revoke-visa (holder principal) (country (string-ascii 50)))
  (let
    (
      (visa-data (map-get? visas { holder: holder, country: country }))
    )
    (asserts! (is-some visa-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender CONTRACT_OWNER)
      (is-eq tx-sender (get issuer (unwrap-panic visa-data)))
    ) ERR_UNAUTHORIZED)
    (map-set visas
      { holder: holder, country: country }
      (merge (unwrap-panic visa-data) { is-revoked: true })
    )
    (ok true)
  )
)

(define-read-only (verify-passport (holder principal))
  (let
    (
      (passport-data (map-get? passports { holder: holder }))
      (current-time stacks-block-height)
    )
    (match passport-data
      passport-info
      (ok {
        valid: (and 
          (not (get is-revoked passport-info))
          (> (get expires-at passport-info) current-time)
        ),
        passport-id: (get passport-id passport-info),
        full-name: (get full-name passport-info),
        nationality: (get nationality passport-info),
        expires-at: (get expires-at passport-info),
        issuer: (get issuer passport-info)
      })
      ERR_PASSPORT_NOT_FOUND
    )
  )
)

(define-read-only (verify-visa (holder principal) (country (string-ascii 50)))
  (let
    (
      (visa-data (map-get? visas { holder: holder, country: country }))
      (current-time stacks-block-height)
    )
    (match visa-data
      visa-info
      (ok {
        valid: (and 
          (not (get is-revoked visa-info))
          (> (get expires-at visa-info) current-time)
          (get entry-allowed visa-info)
        ),
        visa-id: (get visa-id visa-info),
        visa-type: (get visa-type visa-info),
        expires-at: (get expires-at visa-info),
        issuer: (get issuer visa-info)
      })
      ERR_PASSPORT_NOT_FOUND
    )
  )
)

(define-read-only (get-passport (holder principal))
  (map-get? passports { holder: holder })
)

(define-read-only (get-visa (holder principal) (country (string-ascii 50)))
  (map-get? visas { holder: holder, country: country })
)

(define-read-only (is-authorized-issuer (issuer principal))
  (default-to false (map-get? authorized-issuers issuer))
)

(define-read-only (get-issuer-stats (issuer principal))
  (ok {
    passports-issued: (default-to u0 (map-get? passport-counter issuer)),
    visas-issued: (default-to u0 (map-get? visa-counter issuer))
  })
)

(define-read-only (get-system-stats)
  (ok {
    total-passports: (var-get total-passports),
    total-visas: (var-get total-visas)
  })
)

(map-set authorized-issuers CONTRACT_OWNER true)


(define-map border-agents principal bool)

(define-map travel-entries
  { holder: principal, entry-id: (string-ascii 50) }
  {
    country: (string-ascii 50),
    entry-point: (string-ascii 100),
    entry-type: (string-ascii 20),
    timestamp: uint,
    agent: principal,
    purpose: (string-ascii 50)
  }
)

(define-map travel-counter principal uint)
(define-data-var total-entries uint u0)

(define-public (authorize-border-agent (agent principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (ok (map-set border-agents agent true))
  )
)

(define-public (record-travel-entry
  (holder principal)
  (entry-id (string-ascii 50))
  (country (string-ascii 50))
  (entry-point (string-ascii 100))
  (entry-type (string-ascii 20))
  (purpose (string-ascii 50))
)
  (let
    (
      (current-time stacks-block-height)
      (passport-data (map-get? passports { holder: holder }))
    )
    (asserts! (default-to false (map-get? border-agents tx-sender)) ERR_BORDER_AGENT_UNAUTHORIZED)
    (asserts! (is-some passport-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (not (get is-revoked (unwrap-panic passport-data))) ERR_PASSPORT_REVOKED)
    (asserts! (> (get expires-at (unwrap-panic passport-data)) current-time) ERR_PASSPORT_EXPIRED)
    (asserts! (is-none (map-get? travel-entries { holder: holder, entry-id: entry-id })) ERR_DUPLICATE_ENTRY)
    (map-set travel-entries
      { holder: holder, entry-id: entry-id }
      {
        country: country,
        entry-point: entry-point,
        entry-type: entry-type,
        timestamp: current-time,
        agent: tx-sender,
        purpose: purpose
      }
    )
    (map-set travel-counter holder (+ (default-to u0 (map-get? travel-counter holder)) u1))
    (var-set total-entries (+ (var-get total-entries) u1))
    (ok entry-id)
  )
)

(define-read-only (get-travel-entry (holder principal) (entry-id (string-ascii 50)))
  (map-get? travel-entries { holder: holder, entry-id: entry-id })
)

(define-read-only (get-travel-count (holder principal))
  (default-to u0 (map-get? travel-counter holder))
)

(define-read-only (is-authorized-border-agent (agent principal))
  (default-to false (map-get? border-agents agent))
)


(define-map passport-renewals
  { holder: principal, renewal-id: uint }
  {
    old-passport-id: (string-ascii 50),
    new-passport-id: (string-ascii 50),
    renewed-at: uint,
    renewal-reason: (string-ascii 30)
  }
)

(define-map renewal-counter principal uint)
(define-data-var total-renewals uint u0)

(define-public (renew-passport
  (holder principal)
  (new-passport-id (string-ascii 50))
  (renewal-reason (string-ascii 30))
  (validity-years uint)
)
  (let
    (
      (current-time stacks-block-height)
      (passport-data (unwrap! (map-get? passports { holder: holder }) ERR_PASSPORT_NOT_FOUND))
      (expiry-time (+ current-time (* validity-years u31536000)))
      (renewal-count (+ (default-to u0 (map-get? renewal-counter holder)) u1))
      (time-until-expiry (- (get expires-at passport-data) current-time))
    )
    (asserts! (default-to false (map-get? authorized-issuers tx-sender)) ERR_INVALID_ISSUER)
    (asserts! (not (get is-revoked passport-data)) ERR_PASSPORT_REVOKED)
    (asserts! (< time-until-expiry u15552000) ERR_RENEWAL_NOT_ELIGIBLE)
    (asserts! (> validity-years u0) ERR_INVALID_EXPIRY)
    (map-set passport-renewals
      { holder: holder, renewal-id: renewal-count }
      {
        old-passport-id: (get passport-id passport-data),
        new-passport-id: new-passport-id,
        renewed-at: current-time,
        renewal-reason: renewal-reason
      }
    )
    (map-set passports
      { holder: holder }
      (merge passport-data {
        passport-id: new-passport-id,
        issued-at: current-time,
        expires-at: expiry-time,
        issuer: tx-sender
      })
    )
    (map-set renewal-counter holder renewal-count)
    (var-set total-renewals (+ (var-get total-renewals) u1))
    (ok new-passport-id)
  )
)

(define-read-only (get-renewal-history (holder principal))
  (ok {
    renewal-count: (default-to u0 (map-get? renewal-counter holder)),
    total-system-renewals: (var-get total-renewals)
  })
)

(define-read-only (get-renewal-details (holder principal) (renewal-id uint))
  (map-get? passport-renewals { holder: holder, renewal-id: renewal-id })
)

(define-read-only (is-renewal-eligible (holder principal))
  (match (map-get? passports { holder: holder })
    passport-data
    (let
      (
        (current-time stacks-block-height)
        (time-until-expiry (- (get expires-at passport-data) current-time))
      )
      (ok (and
        (not (get is-revoked passport-data))
        (< time-until-expiry u15552000)
      ))
    )
    ERR_PASSPORT_NOT_FOUND
  )
)

(define-map emergency-contacts
  { holder: principal, contact-id: uint }
  {
    name: (string-ascii 100),
    relationship: (string-ascii 30),
    phone: (string-ascii 20),
    email: (string-ascii 100),
    country: (string-ascii 50),
    is-primary: bool,
    registered-at: uint
  }
)

(define-map contact-counter principal uint)
(define-map contact-access-log
  { holder: principal, access-id: uint }
  {
    accessed-by: principal,
    accessed-at: uint,
    reason: (string-ascii 50)
  }
)
(define-map access-counter principal uint)
(define-data-var total-contacts uint u0)

(define-public (register-emergency-contact
  (name (string-ascii 100))
  (relationship (string-ascii 30))
  (phone (string-ascii 20))
  (email (string-ascii 100))
  (country (string-ascii 50))
  (is-primary bool)
)
  (let
    (
      (current-time stacks-block-height)
      (contact-count (default-to u0 (map-get? contact-counter tx-sender)))
      (new-contact-id (+ contact-count u1))
    )
    (asserts! (< contact-count u5) ERR_MAX_CONTACTS_REACHED)
    (asserts! (> (len name) u0) ERR_INVALID_CONTACT_DATA)
    (asserts! (> (len phone) u0) ERR_INVALID_CONTACT_DATA)
    (map-set emergency-contacts
      { holder: tx-sender, contact-id: new-contact-id }
      {
        name: name,
        relationship: relationship,
        phone: phone,
        email: email,
        country: country,
        is-primary: is-primary,
        registered-at: current-time
      }
    )
    (map-set contact-counter tx-sender new-contact-id)
    (var-set total-contacts (+ (var-get total-contacts) u1))
    (ok new-contact-id)
  )
)

(define-public (access-emergency-contacts
  (holder principal)
  (reason (string-ascii 50))
)
  (let
    (
      (current-time stacks-block-height)
      (access-count (+ (default-to u0 (map-get? access-counter holder)) u1))
    )
    (asserts! (default-to false (map-get? border-agents tx-sender)) ERR_BORDER_AGENT_UNAUTHORIZED)
    (asserts! (is-some (map-get? passports { holder: holder })) ERR_PASSPORT_NOT_FOUND)
    (map-set contact-access-log
      { holder: holder, access-id: access-count }
      {
        accessed-by: tx-sender,
        accessed-at: current-time,
        reason: reason
      }
    )
    (map-set access-counter holder access-count)
    (ok (default-to u0 (map-get? contact-counter holder)))
  )
)

(define-read-only (get-emergency-contact (holder principal) (contact-id uint))
  (map-get? emergency-contacts { holder: holder, contact-id: contact-id })
)

(define-constant ERR_INVALID_ACTIVITY (err u300))

(define-map passport-activity
  { holder: principal, activity-id: uint }
  {
    activity-type: (string-ascii 30),
    description: (string-ascii 100),
    timestamp: uint,
    recorded-by: principal,
    impact-score: int
  }
)

(define-map activity-counter principal uint)

(define-map reputation-scores
  { holder: principal }
  {
    trust-score: uint,
    total-activities: uint,
    positive-events: uint,
    negative-events: uint,
    last-updated: uint,
    expedited-eligible: bool
  }
)

(define-data-var total-activities uint u0)

(define-private (calculate-trust-score (positive uint) (negative uint) (total uint))
  (if (is-eq total u0)
    u50
    (let
      (
        (base-score (if (> positive negative) (+ u50 (* (- positive negative) u2)) (- u50 (* (- negative positive) u2))))
        (activity-bonus (if (> total u10) u10 total))
      )
      (if (> (+ base-score activity-bonus) u100) u100 (+ base-score activity-bonus))
    )
  )
)

(define-public (log-passport-activity
  (holder principal)
  (activity-type (string-ascii 30))
  (description (string-ascii 100))
  (impact-score int)
)
  (let
    (
      (current-time stacks-block-height)
      (activity-count (+ (default-to u0 (map-get? activity-counter holder)) u1))
      (passport-data (map-get? passports { holder: holder }))
    )
    (asserts! (default-to false (map-get? border-agents tx-sender)) ERR_BORDER_AGENT_UNAUTHORIZED)
    (asserts! (is-some passport-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (> (len activity-type) u0) ERR_INVALID_ACTIVITY)
    (map-set passport-activity
      { holder: holder, activity-id: activity-count }
      {
        activity-type: activity-type,
        description: description,
        timestamp: current-time,
        recorded-by: tx-sender,
        impact-score: impact-score
      }
    )
    (map-set activity-counter holder activity-count)
    (var-set total-activities (+ (var-get total-activities) u1))
    (ok activity-count)
  )
)

(define-public (update-reputation (holder principal))
  (let
    (
      (current-time stacks-block-height)
      (total (default-to u0 (map-get? activity-counter holder)))
      (current-rep (default-to 
        { trust-score: u50, total-activities: u0, positive-events: u0, negative-events: u0, last-updated: u0, expedited-eligible: false }
        (map-get? reputation-scores { holder: holder })
      ))
      (new-positive (get positive-events current-rep))
      (new-negative (get negative-events current-rep))
      (calculated-score (calculate-trust-score new-positive new-negative total))
    )
    (map-set reputation-scores
      { holder: holder }
      {
        trust-score: calculated-score,
        total-activities: total,
        positive-events: new-positive,
        negative-events: new-negative,
        last-updated: current-time,
        expedited-eligible: (> calculated-score u75)
      }
    )
    (ok calculated-score)
  )
)

(define-read-only (get-activity-feed (holder principal) (limit uint))
  (ok {
    total-activities: (default-to u0 (map-get? activity-counter holder)),
    latest-activity-id: (default-to u0 (map-get? activity-counter holder))
  })
)

(define-read-only (get-activity-details (holder principal) (activity-id uint))
  (map-get? passport-activity { holder: holder, activity-id: activity-id })
)

(define-read-only (get-reputation (holder principal))
  (ok (default-to 
    { trust-score: u50, total-activities: u0, positive-events: u0, negative-events: u0, last-updated: u0, expedited-eligible: false }
    (map-get? reputation-scores { holder: holder })
  ))
)

(define-map passport-flags
  { holder: principal, flag-id: uint }
  {
    flag-type: (string-ascii 30),
    severity: uint,
    reason: (string-ascii 100),
    flagged-by: principal,
    flagged-at: uint,
    is-resolved: bool,
    resolved-at: uint,
    resolution-notes: (string-ascii 100)
  }
)

(define-map flag-counter principal uint)
(define-map active-flags-count principal uint)
(define-data-var total-flags uint u0)

(define-public (flag-passport
  (holder principal)
  (flag-type (string-ascii 30))
  (severity uint)
  (reason (string-ascii 100))
)
  (let
    (
      (current-time stacks-block-height)
      (flag-count (+ (default-to u0 (map-get? flag-counter holder)) u1))
      (active-count (default-to u0 (map-get? active-flags-count holder)))
      (passport-data (map-get? passports { holder: holder }))
    )
    (asserts! (default-to false (map-get? border-agents tx-sender)) ERR_BORDER_AGENT_UNAUTHORIZED)
    (asserts! (is-some passport-data) ERR_PASSPORT_NOT_FOUND)
    (asserts! (and (>= severity u1) (<= severity u5)) ERR_INVALID_SEVERITY)
    (asserts! (> (len reason) u0) ERR_INVALID_ACTIVITY)
    (map-set passport-flags
      { holder: holder, flag-id: flag-count }
      {
        flag-type: flag-type,
        severity: severity,
        reason: reason,
        flagged-by: tx-sender,
        flagged-at: current-time,
        is-resolved: false,
        resolved-at: u0,
        resolution-notes: ""
      }
    )
    (map-set flag-counter holder flag-count)
    (map-set active-flags-count holder (+ active-count u1))
    (var-set total-flags (+ (var-get total-flags) u1))
    (ok flag-count)
  )
)

(define-public (resolve-flag
  (holder principal)
  (flag-id uint)
  (resolution-notes (string-ascii 100))
)
  (let
    (
      (current-time stacks-block-height)
      (flag-data (unwrap! (map-get? passport-flags { holder: holder, flag-id: flag-id }) ERR_FLAG_NOT_FOUND))
      (active-count (default-to u0 (map-get? active-flags-count holder)))
    )
    (asserts! (default-to false (map-get? border-agents tx-sender)) ERR_BORDER_AGENT_UNAUTHORIZED)
    (asserts! (not (get is-resolved flag-data)) ERR_FLAG_RESOLVED)
    (map-set passport-flags
      { holder: holder, flag-id: flag-id }
      (merge flag-data {
        is-resolved: true,
        resolved-at: current-time,
        resolution-notes: resolution-notes
      })
    )
    (map-set active-flags-count holder (if (> active-count u0) (- active-count u1) u0))
    (ok true)
  )
)

(define-read-only (get-flag-details (holder principal) (flag-id uint))
  (map-get? passport-flags { holder: holder, flag-id: flag-id })
)

(define-read-only (get-flag-summary (holder principal))
  (ok {
    total-flags: (default-to u0 (map-get? flag-counter holder)),
    active-flags: (default-to u0 (map-get? active-flags-count holder)),
    system-total-flags: (var-get total-flags)
  })
)