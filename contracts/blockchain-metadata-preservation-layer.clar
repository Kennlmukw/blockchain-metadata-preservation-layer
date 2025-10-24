;; Blockchain Metadata Preservation Layer

(define-map proposal-endorsements
  { governance-identifier: uint, endorser-principal: principal }
  { endorsed: bool }
)

(define-map temporal-authorization
  { record-identifier: uint, requester-principal: principal }
  {
    is-authorized: bool,
    termination-height: uint,
    clearance-tier: uint
  }
)

(define-map interaction-chronicle
  { record-identifier: uint, chronicle-sequence: uint }
  {
    participant-principal: principal,
    operation-category: (string-ascii 32),
    event-height: uint,
    supplemental-info: (string-ascii 64)
  }
)

(define-map chronicle-sequence-tracker
  { record-identifier: uint }
  { sequence-total: uint }
)


(define-data-var record-counter uint u0)
(define-data-var governance-counter uint u0)
(define-constant SYSTEM_OWNER tx-sender)

(define-constant ERROR_NOT_FOUND (err u401))
(define-constant ERROR_ALREADY_EXISTS (err u402))
(define-constant ERROR_SIZE_VIOLATION (err u403))
(define-constant ERROR_PARAM_INVALID (err u404))
(define-constant ERROR_UNAUTHORIZED (err u405))
(define-constant ERROR_AUTH_FAILURE (err u406))
(define-constant ERROR_OWNER_REQUIRED (err u400))
(define-constant ERROR_TAG_INVALID (err u407))
(define-constant ERROR_PERMISSION_LACK (err u408))

(define-map stored-records
  { record-identifier: uint }
  {
    title-label: (string-ascii 64),
    ownership-principal: principal,
    byte-capacity: uint,
    block-timestamp: uint,
    descriptive-text: (string-ascii 128),
    label-collection: (list 10 (string-ascii 32))
  }
)

(define-map authorization-matrix
  { record-identifier: uint, requester-principal: principal }
  { is-authorized: bool }
)

(define-map verification-ledger
  { record-identifier: uint, verification-sequence: uint }
  {
    checksum-value: (buff 32),
    validator-principal: principal,
    validation-height: uint,
    status-indicator: (string-ascii 16)
  }
)

(define-map verification-sequence-tracker
  { record-identifier: uint }
  { sequence-total: uint }
)

(define-map frequency-monitor
  { record-identifier: uint, requester-principal: principal }
  {
    total-attempts: uint,
    initial-height: uint,
    recent-height: uint,
    sequential-attempts: uint,
    peak-rate: uint
  }
)

(define-map security-blocklist
  { blocked-principal: principal }
  {
    is-blocked: bool,
    reason-description: (string-ascii 64),
    restriction-height: uint
  }
)

(define-map governance-proposals
  { governance-identifier: uint }
  {
    target-record: uint,
    initiator-principal: principal,
    action-category: (string-ascii 32),
    affected-principal: (optional principal),
    signature-threshold: uint,
    signature-tally: uint,
    deadline-height: uint,
    is-executed: bool
  }
)


(define-public (establish-new-record 
  (title-label (string-ascii 64))
  (byte-capacity uint)
  (descriptive-text (string-ascii 128))
  (label-collection (list 10 (string-ascii 32)))
)
  (let
    (
      (record-identifier (+ (var-get record-counter) u1))
    )
    (asserts! (> (len title-label) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len title-label) u65) ERROR_SIZE_VIOLATION)
    (asserts! (> byte-capacity u0) ERROR_PARAM_INVALID)
    (asserts! (< byte-capacity u1000000000) ERROR_PARAM_INVALID)
    (asserts! (> (len descriptive-text) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len descriptive-text) u129) ERROR_SIZE_VIOLATION)
    (asserts! (label-collection-verification label-collection) ERROR_TAG_INVALID)

    (map-insert stored-records
      { record-identifier: record-identifier }
      {
        title-label: title-label,
        ownership-principal: tx-sender,
        byte-capacity: byte-capacity,
        block-timestamp: block-height,
        descriptive-text: descriptive-text,
        label-collection: label-collection
      }
    )

    (map-insert authorization-matrix
      { record-identifier: record-identifier, requester-principal: tx-sender }
      { is-authorized: true }
    )

    (var-set record-counter record-identifier)
    (ok record-identifier)
  )
)

(define-public (reassign-ownership (record-identifier uint) (successor-principal principal))
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal record-information) tx-sender) ERROR_UNAUTHORIZED)

    (map-set stored-records
      { record-identifier: record-identifier }
      (merge record-information { ownership-principal: successor-principal })
    )
    (ok true)
  )
)

(define-public (amend-record-attributes 
  (record-identifier uint)
  (updated-title (string-ascii 64))
  (updated-capacity uint)
  (updated-description (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal record-information) tx-sender) ERROR_UNAUTHORIZED)
    (asserts! (> (len updated-title) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len updated-title) u65) ERROR_SIZE_VIOLATION)
    (asserts! (> updated-capacity u0) ERROR_PARAM_INVALID)
    (asserts! (< updated-capacity u1000000000) ERROR_PARAM_INVALID)
    (asserts! (> (len updated-description) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len updated-description) u129) ERROR_SIZE_VIOLATION)
    (asserts! (label-collection-verification updated-labels) ERROR_TAG_INVALID)

    (map-set stored-records
      { record-identifier: record-identifier }
      (merge record-information { 
        title-label: updated-title, 
        byte-capacity: updated-capacity, 
        descriptive-text: updated-description, 
        label-collection: updated-labels 
      })
    )
    (ok true)
  )
)

(define-public (register-verification-checkpoint 
  (record-identifier uint) 
  (checksum-value (buff 32)) 
  (verification-memo (string-ascii 64))
)
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
      (existing-sequence (default-to u0 (get sequence-total (map-get? verification-sequence-tracker { record-identifier: record-identifier }))))
      (verification-sequence (+ existing-sequence u1))
      (authorization-exists (is-some (map-get? authorization-matrix { record-identifier: record-identifier, requester-principal: tx-sender })))
      (ownership-match (is-eq (get ownership-principal record-information) tx-sender))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (or authorization-exists ownership-match) ERROR_UNAUTHORIZED)
    (asserts! (is-eq (len checksum-value) u32) ERROR_PARAM_INVALID)
    (asserts! (> (len verification-memo) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len verification-memo) u65) ERROR_SIZE_VIOLATION)

    (map-set verification-ledger
      { record-identifier: record-identifier, verification-sequence: verification-sequence }
      {
        checksum-value: checksum-value,
        validator-principal: tx-sender,
        validation-height: block-height,
        status-indicator: "VERIFIED"
      }
    )

    (map-set verification-sequence-tracker
      { record-identifier: record-identifier }
      { sequence-total: verification-sequence }
    )
    (ok verification-sequence)
  )
)

(define-public (document-access-pattern (record-identifier uint) (operation-label (string-ascii 32)))
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
      (existing-monitor (default-to 
        { total-attempts: u0, initial-height: block-height, recent-height: block-height, sequential-attempts: u0, peak-rate: u0 }
        (map-get? frequency-monitor { record-identifier: record-identifier, requester-principal: tx-sender })
      ))
      (height-differential (- block-height (get recent-height existing-monitor)))
      (sequence-condition (< height-differential u10))
      (updated-sequence (if sequence-condition (+ (get sequential-attempts existing-monitor) u1) u1))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (> (len operation-label) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len operation-label) u33) ERROR_SIZE_VIOLATION)

    (asserts! (not (default-to false (get is-blocked (map-get? security-blocklist { blocked-principal: tx-sender })))) ERROR_UNAUTHORIZED)

    (map-set frequency-monitor
      { record-identifier: record-identifier, requester-principal: tx-sender }
      {
        total-attempts: (+ (get total-attempts existing-monitor) u1),
        initial-height: (get initial-height existing-monitor),
        recent-height: block-height,
        sequential-attempts: updated-sequence,
        peak-rate: (if (> updated-sequence (get peak-rate existing-monitor)) 
                             updated-sequence 
                             (get peak-rate existing-monitor))
      }
    )

    (if (> updated-sequence u50)
      (map-set security-blocklist
        { blocked-principal: tx-sender }
        {
          is-blocked: true,
          reason-description: "Suspicious access pattern detected",
          restriction-height: block-height
        }
      )
      true
    )

    (ok (+ (get total-attempts existing-monitor) u1))
  )
)

(define-private (record-presence-check (record-identifier uint))
  (is-some (map-get? stored-records { record-identifier: record-identifier }))
)

(define-private (ownership-verification (record-identifier uint) (ownership-principal principal))
  (match (map-get? stored-records { record-identifier: record-identifier })
    record-information (is-eq (get ownership-principal record-information) ownership-principal)
    false
  )
)

(define-private (extract-byte-capacity (record-identifier uint))
  (default-to u0
    (get byte-capacity
      (map-get? stored-records { record-identifier: record-identifier })
    )
  )
)

(define-private (label-format-check (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

(define-private (label-collection-verification (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter label-format-check labels)) (len labels))
  )
)

(define-private (apply-authorization (requester-principal principal) (record-identifier uint))
  (begin
    (map-set authorization-matrix
      { record-identifier: record-identifier, requester-principal: requester-principal }
      { is-authorized: true }
    )
    record-identifier
  )
)

(define-public (initiate-governance-proposal 
  (record-identifier uint) 
  (action-category (string-ascii 32)) 
  (affected-principal (optional principal)) 
  (signature-threshold uint)
)
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
      (governance-identifier (+ (var-get governance-counter) u1))
      (deadline-height (+ block-height u1440))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal record-information) tx-sender) ERROR_UNAUTHORIZED)
    (asserts! (> (len action-category) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len action-category) u33) ERROR_SIZE_VIOLATION)
    (asserts! (>= signature-threshold u2) ERROR_PARAM_INVALID)
    (asserts! (<= signature-threshold u10) ERROR_PARAM_INVALID)

    (map-set proposal-endorsements
      { governance-identifier: governance-identifier, endorser-principal: tx-sender }
      { endorsed: true }
    )

    (var-set governance-counter governance-identifier)
    (ok governance-identifier)
  )
)

(define-public (authorize-time-bounded 
  (record-identifier uint) 
  (requester-principal principal) 
  (duration-blocks uint) 
  (clearance-tier uint)
)
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
      (termination-height (+ block-height duration-blocks))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal record-information) tx-sender) ERROR_UNAUTHORIZED)
    (asserts! (> duration-blocks u0) ERROR_PARAM_INVALID)
    (asserts! (<= duration-blocks u1000000) ERROR_PARAM_INVALID)
    (asserts! (>= clearance-tier u1) ERROR_PARAM_INVALID)
    (asserts! (<= clearance-tier u5) ERROR_PARAM_INVALID)
    (ok termination-height)
  )
)

(define-public (chronicle-interaction 
  (record-identifier uint) 
  (operation-category (string-ascii 32)) 
  (supplemental-info (string-ascii 64))
)
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
      (existing-sequence (default-to u0 (get sequence-total (map-get? chronicle-sequence-tracker { record-identifier: record-identifier }))))
      (chronicle-sequence (+ existing-sequence u1))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (> (len operation-category) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len operation-category) u33) ERROR_SIZE_VIOLATION)
    (asserts! (> (len supplemental-info) u0) ERROR_SIZE_VIOLATION)
    (asserts! (< (len supplemental-info) u65) ERROR_SIZE_VIOLATION)

    (map-set interaction-chronicle
      { record-identifier: record-identifier, chronicle-sequence: chronicle-sequence }
      {
        participant-principal: tx-sender,
        operation-category: operation-category,
        event-height: block-height,
        supplemental-info: supplemental-info
      }
    )

    (map-set chronicle-sequence-tracker
      { record-identifier: record-identifier }
      { sequence-total: chronicle-sequence }
    )

    (ok chronicle-sequence)
  )
)

(define-public (mass-authorize-principals (record-identifier uint) (principal-roster (list 20 principal)))
  (let
    (
      (record-information (unwrap! (map-get? stored-records { record-identifier: record-identifier }) ERROR_NOT_FOUND))
    )
    (asserts! (record-presence-check record-identifier) ERROR_NOT_FOUND)
    (asserts! (is-eq (get ownership-principal record-information) tx-sender) ERROR_UNAUTHORIZED)
    (asserts! (> (len principal-roster) u0) ERROR_PARAM_INVALID)
    (asserts! (<= (len principal-roster) u20) ERROR_PARAM_INVALID)

    (fold apply-authorization principal-roster record-identifier)
    (ok (len principal-roster))
  )
)

