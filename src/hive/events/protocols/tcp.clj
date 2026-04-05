(ns hive.events.protocols.tcp
  "RFC 793 TCP connection lifecycle FSM.

   Implements the complete TCP state machine (11 states) as a
   hive.events.fsm spec, reifying IProtocolFSM for composition
   with TLS, HTTP, and application-layer sub-FSMs.

   States: closed, listen, syn-sent, syn-received, established,
   fin-wait-1, fin-wait-2, close-wait, closing, last-ack, time-wait.

   The ::established state is composable — TLS or HTTP FSMs can be
   plugged in via the sub-FSM mechanism (composable-states slot).

   Resources required:
     :transport — ITransport (send!/recv! for TCP segments)
     :timer     — ITimer (2MSL timeout in TIME-WAIT)

   Factory: (make-tcp-fsm opts) where opts may include:
     :msl-ms          — Maximum Segment Lifetime in ms (default 120000)
     :recv-timeout-ms — recv! timeout in ms (default 30000)"
  (:require [hive.events.protocols.core :as proto]
            [hive.events.fsm :as fsm]))

;; =============================================================================
;; Constants
;; =============================================================================

(def ^:const default-msl-ms
  "Maximum Segment Lifetime per RFC 793 (2 minutes = 120000ms)."
  120000)

(def ^:const default-recv-timeout-ms
  "Default timeout for recv! calls."
  30000)

;; =============================================================================
;; Internal helpers
;; =============================================================================

(defn- send-seg!
  "Send a TCP segment via transport. Side-effecting."
  [resources seg-type data]
  (proto/send! (:transport resources)
    {:type    seg-type
     :seq-num (:seq-num data 0)
     :ack-num (:ack-num data 0)}
    {}))

(defn- recv-seg!
  "Receive next segment/event from transport."
  [resources data]
  (:data (proto/recv! (:transport resources)
           {:timeout-ms (:recv-timeout-ms data default-recv-timeout-ms)})))

(defn- transition?
  "Dispatch predicate: does data have this :transition value?"
  [target]
  (fn [data] (= (:transition data) target)))

(defn- track
  "Append state keyword to :state-history for observability."
  [data state]
  (update data :state-history (fnil conj []) state))

;; =============================================================================
;; FSM Spec — pure data + handler fns
;; =============================================================================

(defn- tcp-fsm-spec
  "Build the TCP FSM spec map. Closes over opts for 2MSL timeout."
  [opts]
  (let [two-msl-ms (* 2 (:msl-ms opts default-msl-ms))]
    {:fsm
     {;; ── Entry point ──────────────────────────────────────────────
      ::fsm/start
      {:handler    (fn [_r data] data)
       :dispatches [[::closed (constantly true)]]}

      ;; ── CLOSED ─────────────────────────────────────────────────
      ;; Initial state (passive/active open) and terminal state.
      ;; Re-entered from TIME-WAIT and LAST-ACK with :terminated? true.
      ::closed
      {:handler
       (fn [resources data]
         (let [data (track data ::closed)]
           (if (:terminated? data)
             data
             (case (:event data)
               :active-open
               (do (send-seg! resources :syn data)
                   (-> data
                       (update :seq-num (fnil inc 0))
                       (assoc :transition :syn-sent)))

               :passive-open
               (assoc data :transition :listen)

               ;; No recognized event → terminal
               (assoc data :terminated? true)))))
       :dispatches [[::fsm/end  :terminated?]
                    [::syn-sent (transition? :syn-sent)]
                    [::listen   (transition? :listen)]]}

      ;; ── LISTEN ─────────────────────────────────────────────────
      ;; Passive open — waiting for incoming SYN.
      ::listen
      {:handler
       (fn [resources data]
         (let [data (track data ::listen)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :syn
             (do (send-seg! resources :syn+ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :syn-received)
                     (update :seq-num (fnil inc 0))))

             :close
             (assoc data :transition :closed-terminal :terminated? true)

             ;; Unexpected segment
             (assoc data :transition :error
                         :error-reason (str "Unexpected in LISTEN: " (:type seg))))))
       :dispatches [[::syn-received (transition? :syn-received)]
                    [::closed       :terminated?]
                    [::fsm/error    (transition? :error)]]}

      ;; ── SYN-SENT ──────────────────────────────────────────────
      ;; Active open — SYN already sent by CLOSED handler. Waiting
      ;; for SYN+ACK (normal) or SYN (simultaneous open).
      ::syn-sent
      {:handler
       (fn [resources data]
         (let [data (track data ::syn-sent)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :syn+ack
             (do (send-seg! resources :ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :established)))

             :syn ;; Simultaneous open
             (do (send-seg! resources :syn+ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :syn-received)
                     (update :seq-num (fnil inc 0))))

             ;; Timeout or unexpected → close
             (assoc data :transition :closed-terminal :terminated? true))))
       :dispatches [[::established   (transition? :established)]
                    [::syn-received  (transition? :syn-received)]
                    [::closed        :terminated?]]}

      ;; ── SYN-RECEIVED ──────────────────────────────────────────
      ;; SYN received, SYN+ACK sent. Waiting for ACK to complete
      ;; the three-way handshake.
      ::syn-received
      {:handler
       (fn [resources data]
         (let [data (track data ::syn-received)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :ack
             (assoc data :transition :established)

             :close ;; Close before handshake completes
             (do (send-seg! resources :fin data)
                 (-> data
                     (update :seq-num (fnil inc 0))
                     (assoc :transition :fin-wait-1)))

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in SYN-RECEIVED: " (:type seg))))))
       :dispatches [[::established (transition? :established)]
                    [::fin-wait-1  (transition? :fin-wait-1)]
                    [::fsm/error   (transition? :error)]]}

      ;; ── ESTABLISHED ────────────────────────────────────────────
      ;; Data transfer state. Composable slot for TLS/HTTP sub-FSMs.
      ;; Waits for :close (app) or :fin (peer) events.
      ::established
      {:handler
       (fn [resources data]
         (let [data (track data ::established)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :fin ;; Peer initiates close
             (do (send-seg! resources :ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :close-wait)))

             :close ;; Application initiates close
             (do (send-seg! resources :fin data)
                 (-> data
                     (update :seq-num (fnil inc 0))
                     (assoc :transition :fin-wait-1)))

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in ESTABLISHED: " (:type seg))))))
       :dispatches [[::close-wait (transition? :close-wait)]
                    [::fin-wait-1 (transition? :fin-wait-1)]
                    [::fsm/error  (transition? :error)]]}

      ;; ── FIN-WAIT-1 ────────────────────────────────────────────
      ;; Close initiated, FIN sent. Waiting for ACK of our FIN,
      ;; or peer's FIN (simultaneous close), or both (FIN+ACK).
      ::fin-wait-1
      {:handler
       (fn [resources data]
         (let [data (track data ::fin-wait-1)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :ack
             (assoc data :transition :fin-wait-2)

             :fin ;; Simultaneous close — peer also sent FIN
             (do (send-seg! resources :ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :closing)))

             :fin+ack ;; Peer sends FIN+ACK together
             (do (send-seg! resources :ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :time-wait)))

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in FIN-WAIT-1: " (:type seg))))))
       :dispatches [[::fin-wait-2 (transition? :fin-wait-2)]
                    [::closing    (transition? :closing)]
                    [::time-wait  (transition? :time-wait)]
                    [::fsm/error  (transition? :error)]]}

      ;; ── FIN-WAIT-2 ────────────────────────────────────────────
      ;; Our FIN was ACKed. Waiting for peer's FIN.
      ::fin-wait-2
      {:handler
       (fn [resources data]
         (let [data (track data ::fin-wait-2)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :fin
             (do (send-seg! resources :ack
                   (assoc data :ack-num (inc (:seq-num seg 0))))
                 (-> data
                     (assoc :peer-seq-num (:seq-num seg 0)
                            :ack-num      (inc (:seq-num seg 0))
                            :transition   :time-wait)))

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in FIN-WAIT-2: " (:type seg))))))
       :dispatches [[::time-wait (transition? :time-wait)]
                    [::fsm/error (transition? :error)]]}

      ;; ── CLOSE-WAIT ────────────────────────────────────────────
      ;; Peer's FIN received, ACK sent. Waiting for application
      ;; to issue close (then we send our FIN).
      ::close-wait
      {:handler
       (fn [resources data]
         (let [data (track data ::close-wait)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :close ;; Application issues close
             (do (send-seg! resources :fin data)
                 (-> data
                     (update :seq-num (fnil inc 0))
                     (assoc :transition :last-ack)))

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in CLOSE-WAIT: " (:type seg))))))
       :dispatches [[::last-ack  (transition? :last-ack)]
                    [::fsm/error (transition? :error)]]}

      ;; ── CLOSING ────────────────────────────────────────────────
      ;; Simultaneous close — both sides sent FIN. Waiting for
      ;; ACK of our FIN.
      ::closing
      {:handler
       (fn [resources data]
         (let [data (track data ::closing)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :ack
             (assoc data :transition :time-wait)

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in CLOSING: " (:type seg))))))
       :dispatches [[::time-wait (transition? :time-wait)]
                    [::fsm/error (transition? :error)]]}

      ;; ── LAST-ACK ──────────────────────────────────────────────
      ;; Waiting for final ACK after we sent our FIN (passive close).
      ::last-ack
      {:handler
       (fn [resources data]
         (let [data (track data ::last-ack)
               seg  (recv-seg! resources data)]
           (case (:type seg)
             :ack
             (assoc data :terminated? true)

             ;; Unexpected
             (assoc data :transition :error
                         :error-reason (str "Unexpected in LAST-ACK: " (:type seg))))))
       :dispatches [[::closed    :terminated?]
                    [::fsm/error (transition? :error)]]}

      ;; ── TIME-WAIT ─────────────────────────────────────────────
      ;; 2MSL timeout before final close. Ensures delayed segments
      ;; from this connection don't interfere with new ones.
      ::time-wait
      {:handler
       (fn [resources data]
         (let [data  (track data ::time-wait)
               timer (:timer resources)
               p     (promise)]
           (if timer
             (do (proto/schedule! timer two-msl-ms #(deliver p :timeout))
                 (deref p (+ two-msl-ms 1000) :timeout))
             (Thread/sleep two-msl-ms))
           (assoc data :terminated? true)))
       :dispatches [[::closed (constantly true)]]}}}))

;; =============================================================================
;; IProtocolFSM — reification
;; =============================================================================

(defn make-tcp-fsm
  "Create a TCP protocol FSM instance.

   opts (all optional):
     :msl-ms          — Maximum Segment Lifetime in ms (default 120000)
     :recv-timeout-ms — recv! timeout in ms (default 30000)

   Returns: IProtocolFSM implementation for TCP.

   Usage:
     (def tcp (make-tcp-fsm {}))
     (def resources (proto/make-resources my-transport my-timer))
     (proto/run-session tcp resources {:event :active-open})"
  [opts]
  (let [opts     (merge {:msl-ms          default-msl-ms
                         :recv-timeout-ms default-recv-timeout-ms}
                        opts)
        spec     (tcp-fsm-spec opts)
        compiled (delay (fsm/compile spec))]
    (reify proto/IProtocolFSM
      (protocol-id [_] :tcp)
      (fsm-spec [_] spec)
      (compiled [_] @compiled)
      (initial-data [_ session-opts]
        (merge {:seq-num          0
                :ack-num          0
                :state-history    []
                :recv-timeout-ms  (:recv-timeout-ms opts)
                :two-msl-ms       (* 2 (:msl-ms opts))}
               session-opts))
      (terminal-states [_] #{::closed})
      (composable-states [_] {::established :application}))))
