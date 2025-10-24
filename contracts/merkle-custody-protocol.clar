;; Merkle Chain Custody Protocol - Decentralized asset tracking framework

;; Permission tracking by activity profile
(define-map activity-profiles
  { record-identifier: uint, profile-principal: principal }
  {
    total-interactions: uint,
    initial-height: uint,
    recent-height: uint,
    consecutive-interactions: uint,
    peak-hourly-rate: uint
  }
)

;; Security restrictions for suspicious actors
(define-map restricted-actors
  { actor-principal: principal }
  {
    is-restricted: bool,
    restriction-basis: (string-ascii 64),
    restriction-height: uint
  }
)

;; Verification snapshot storage
(define-map verification-snapshots
  { record-identifier: uint, snapshot-sequence: uint }
  {
    payload-fingerprint: (buff 32),
    verifying-principal: principal,
    snapshot-height: uint,
    verification-label: (string-ascii 16)
  }
)
;; Audit trail for record interactions
(define-map interaction-chronicle
  { record-identifier: uint, chronicle-index: uint }
  {
    performing-principal: principal,
    interaction-category: (string-ascii 32),
    occurrence-height: uint,
    interaction-metadata: (string-ascii 64)
  }
)

;; Chronicle counters per record
(define-map chronicle-tallies
  { record-identifier: uint }
  { total-chronicles: uint }
)

;; System administrator principal
(define-constant root-authority tx-sender)

;; Response codes for operation outcomes
(define-constant ERR_NO_SUCH_RECORD (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_SIZE_CONSTRAINT (err u403))
(define-constant ERR_BAD_PARAMS (err u404))
(define-constant ERR_NO_AUTH (err u405))
(define-constant ERR_BAD_CREDENTIALS (err u406))
(define-constant ERR_ADMIN_REQUIRED (err u400))
(define-constant ERR_BAD_CLASSIFICATION (err u407))
(define-constant ERR_PERMISSION_LEVEL (err u408))

;; Global sequence tracker
(define-data-var record-sequence uint u0)

;; Core asset record storage
(define-map asset-records
  { record-identifier: uint }
  {
    asset-label: (string-ascii 64),
    custodian-principal: principal,
    payload-bytes: uint,
    genesis-height: uint,
    metadata-descriptor: (string-ascii 128),
    classification-tokens: (list 10 (string-ascii 32))
  }
)

;; Authorization matrix for record access
(define-map authorization-matrix
  { record-identifier: uint, requesting-principal: principal }
  { is-authorized: bool }
)

;; Snapshot counters per record
(define-map snapshot-tallies
  { record-identifier: uint }
  { snapshot-count: uint }
)

;; Multi-party approval structures
(define-map approval-initiatives
  { initiative-identifier: uint }
  {
    subject-record: uint,
    initiating-principal: principal,
    operation-category: (string-ascii 32),
    affected-principal: (optional principal),
    threshold-signatures: uint,
    collected-signatures: uint,
    deadline-height: uint,
    is-executed: bool
  }
)

;; Signature collection for initiatives
(define-map initiative-endorsements
  { initiative-identifier: uint, endorsing-principal: principal }
  { has-endorsed: bool }
)

;; Initiative counter
(define-data-var initiative-sequence uint u0)

;; Temporal authorization grants
(define-map temporal-authorizations
  { record-identifier: uint, requesting-principal: principal }
  {
    is-authorized: bool,
    deadline-height: uint,
    privilege-tier: uint
  }
)

;; Custodian transfer operation
(define-public (transfer-custodianship (record-identifier uint) (successor-principal principal))
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_NO_AUTH)

    (map-set asset-records
      { record-identifier: record-identifier }
      (merge record-data { custodian-principal: successor-principal })
    )
    (ok true)
  )
)

;; Asset record attribute modification
(define-public (update-asset-attributes 
  (record-identifier uint)
  (updated-label (string-ascii 64))
  (updated-bytes uint)
  (updated-descriptor (string-ascii 128))
  (updated-tokens (list 10 (string-ascii 32)))
)
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len updated-label) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len updated-label) u65) ERR_SIZE_CONSTRAINT)
    (asserts! (> updated-bytes u0) ERR_BAD_PARAMS)
    (asserts! (< updated-bytes u1000000000) ERR_BAD_PARAMS)
    (asserts! (> (len updated-descriptor) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len updated-descriptor) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (validate-classification-set updated-tokens) ERR_BAD_CLASSIFICATION)

    (map-set asset-records
      { record-identifier: record-identifier }
      (merge record-data { 
        asset-label: updated-label, 
        payload-bytes: updated-bytes, 
        metadata-descriptor: updated-descriptor, 
        classification-tokens: updated-tokens 
      })
    )
    (ok true)
  )
)

;; Verification snapshot creation with fingerprinting
(define-public (capture-verification-snapshot 
  (record-identifier uint) 
  (payload-fingerprint (buff 32)) 
  (verification-notes (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
      (current-tally (default-to u0 (get snapshot-count (map-get? snapshot-tallies { record-identifier: record-identifier }))))
      (snapshot-sequence (+ current-tally u1))
      (has-authorization (is-some (map-get? authorization-matrix { record-identifier: record-identifier, requesting-principal: tx-sender })))
      (is-custodian (is-eq (get custodian-principal record-data) tx-sender))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (or has-authorization is-custodian) ERR_NO_AUTH)
    (asserts! (is-eq (len payload-fingerprint) u32) ERR_BAD_PARAMS)
    (asserts! (> (len verification-notes) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len verification-notes) u65) ERR_SIZE_CONSTRAINT)

    (map-set verification-snapshots
      { record-identifier: record-identifier, snapshot-sequence: snapshot-sequence }
      {
        payload-fingerprint: payload-fingerprint,
        verifying-principal: tx-sender,
        snapshot-height: block-height,
        verification-label: "VERIFIED"
      }
    )

    (map-set snapshot-tallies
      { record-identifier: record-identifier }
      { snapshot-count: snapshot-sequence }
    )
    (ok snapshot-sequence)
  )
)

;; Activity pattern monitoring and recording
(define-public (track-interaction-pattern (record-identifier uint) (interaction-type (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
      (current-profile (default-to 
        { total-interactions: u0, initial-height: block-height, recent-height: block-height, consecutive-interactions: u0, peak-hourly-rate: u0 }
        (map-get? activity-profiles { record-identifier: record-identifier, profile-principal: tx-sender })
      ))
      (height-delta (- block-height (get recent-height current-profile)))
      (is-consecutive (< height-delta u10))
      (updated-consecutive (if is-consecutive (+ (get consecutive-interactions current-profile) u1) u1))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (> (len interaction-type) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len interaction-type) u33) ERR_SIZE_CONSTRAINT)

    (asserts! (not (default-to false (get is-restricted (map-get? restricted-actors { actor-principal: tx-sender })))) ERR_NO_AUTH)

    (map-set activity-profiles
      { record-identifier: record-identifier, profile-principal: tx-sender }
      {
        total-interactions: (+ (get total-interactions current-profile) u1),
        initial-height: (get initial-height current-profile),
        recent-height: block-height,
        consecutive-interactions: updated-consecutive,
        peak-hourly-rate: (if (> updated-consecutive (get peak-hourly-rate current-profile)) 
                             updated-consecutive 
                             (get peak-hourly-rate current-profile))
      }
    )

    (if (> updated-consecutive u50)
      (map-set restricted-actors
        { actor-principal: tx-sender }
        {
          is-restricted: true,
          restriction-basis: "Suspicious access pattern detected",
          restriction-height: block-height
        }
      )
      true
    )

    (ok (+ (get total-interactions current-profile) u1))
  )
)

;; Validation helpers for input constraints
(define-private (validate-classification-token (token (string-ascii 32)))
  (and 
    (> (len token) u0)
    (< (len token) u33)
  )
)

(define-private (validate-classification-set (tokens (list 10 (string-ascii 32))))
  (and
    (> (len tokens) u0)
    (<= (len tokens) u10)
    (is-eq (len (filter validate-classification-token tokens)) (len tokens))
  )
)

;; Record existence checker
(define-private (record-exists-check (record-identifier uint))
  (is-some (map-get? asset-records { record-identifier: record-identifier }))
)

;; Custodian verification helper
(define-private (verify-custodian (record-identifier uint) (custodian-principal principal))
  (match (map-get? asset-records { record-identifier: record-identifier })
    record-data (is-eq (get custodian-principal record-data) custodian-principal)
    false
  )
)

;; Payload size retrieval helper
(define-private (fetch-payload-bytes (record-identifier uint))
  (default-to u0
    (get payload-bytes
      (map-get? asset-records { record-identifier: record-identifier })
    )
  )
)

;; Helper for bulk authorization assignment
(define-private (assign-single-authorization (requesting-principal principal) (record-identifier uint))
  (begin
    (map-set authorization-matrix
      { record-identifier: record-identifier, requesting-principal: requesting-principal }
      { is-authorized: true }
    )
    record-identifier
  )
)

;; Primary asset record creation endpoint
(define-public (register-new-asset 
  (asset-label (string-ascii 64))
  (payload-bytes uint)
  (metadata-descriptor (string-ascii 128))
  (classification-tokens (list 10 (string-ascii 32)))
)
  (let
    (
      (record-identifier (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len asset-label) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len asset-label) u65) ERR_SIZE_CONSTRAINT)
    (asserts! (> payload-bytes u0) ERR_BAD_PARAMS)
    (asserts! (< payload-bytes u1000000000) ERR_BAD_PARAMS)
    (asserts! (> (len metadata-descriptor) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len metadata-descriptor) u129) ERR_SIZE_CONSTRAINT)
    (asserts! (validate-classification-set classification-tokens) ERR_BAD_CLASSIFICATION)

    (map-insert asset-records
      { record-identifier: record-identifier }
      {
        asset-label: asset-label,
        custodian-principal: tx-sender,
        payload-bytes: payload-bytes,
        genesis-height: block-height,
        metadata-descriptor: metadata-descriptor,
        classification-tokens: classification-tokens
      }
    )

    (map-insert authorization-matrix
      { record-identifier: record-identifier, requesting-principal: tx-sender }
      { is-authorized: true }
    )

    (var-set record-sequence record-identifier)
    (ok record-identifier)
  )
)

;; Multi-party approval initiative creation
(define-public (initiate-approval-process 
  (record-identifier uint) 
  (operation-category (string-ascii 32)) 
  (affected-principal (optional principal)) 
  (threshold-signatures uint)
)
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
      (initiative-identifier (+ (var-get initiative-sequence) u1))
      (deadline-height (+ block-height u1440))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len operation-category) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len operation-category) u33) ERR_SIZE_CONSTRAINT)
    (asserts! (>= threshold-signatures u2) ERR_BAD_PARAMS)
    (asserts! (<= threshold-signatures u10) ERR_BAD_PARAMS)

    (map-set initiative-endorsements
      { initiative-identifier: initiative-identifier, endorsing-principal: tx-sender }
      { has-endorsed: true }
    )

    (var-set initiative-sequence initiative-identifier)
    (ok initiative-identifier)
  )
)

;; Time-limited authorization grant
(define-public (grant-temporal-authorization 
  (record-identifier uint) 
  (requesting-principal principal) 
  (duration-heights uint) 
  (privilege-tier uint)
)
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
      (deadline-height (+ block-height duration-heights))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_NO_AUTH)
    (asserts! (> duration-heights u0) ERR_BAD_PARAMS)
    (asserts! (<= duration-heights u1000000) ERR_BAD_PARAMS)
    (asserts! (>= privilege-tier u1) ERR_BAD_PARAMS)
    (asserts! (<= privilege-tier u5) ERR_BAD_PARAMS)
    (ok deadline-height)
  )
)

;; Interaction chronicle entry creation
(define-public (chronicle-interaction 
  (record-identifier uint) 
  (interaction-category (string-ascii 32)) 
  (interaction-metadata (string-ascii 64))
)
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
      (current-tally (default-to u0 (get total-chronicles (map-get? chronicle-tallies { record-identifier: record-identifier }))))
      (chronicle-index (+ current-tally u1))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (> (len interaction-category) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len interaction-category) u33) ERR_SIZE_CONSTRAINT)
    (asserts! (> (len interaction-metadata) u0) ERR_SIZE_CONSTRAINT)
    (asserts! (< (len interaction-metadata) u65) ERR_SIZE_CONSTRAINT)

    (map-set interaction-chronicle
      { record-identifier: record-identifier, chronicle-index: chronicle-index }
      {
        performing-principal: tx-sender,
        interaction-category: interaction-category,
        occurrence-height: block-height,
        interaction-metadata: interaction-metadata
      }
    )

    (map-set chronicle-tallies
      { record-identifier: record-identifier }
      { total-chronicles: chronicle-index }
    )

    (ok chronicle-index)
  )
)

;; Batch authorization assignment
(define-public (assign-bulk-authorizations (record-identifier uint) (principal-collection (list 20 principal)))
  (let
    (
      (record-data (unwrap! (map-get? asset-records { record-identifier: record-identifier }) ERR_NO_SUCH_RECORD))
    )
    (asserts! (record-exists-check record-identifier) ERR_NO_SUCH_RECORD)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len principal-collection) u0) ERR_BAD_PARAMS)
    (asserts! (<= (len principal-collection) u20) ERR_BAD_PARAMS)

    (fold assign-single-authorization principal-collection record-identifier)
    (ok (len principal-collection))
  )
)

