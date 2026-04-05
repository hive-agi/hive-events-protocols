(ns hive.events.protocols.tcp-test
  "Tests for the RFC 793 TCP connection lifecycle FSM.

   Uses mock ITransport (segment queue) and mock ITimer (immediate fire)
   to verify state transitions without real I/O."
  (:require [clojure.test :refer [deftest is testing]]
            [hive.events.protocols.tcp :as tcp]
            [hive.events.protocols.core :as proto]
            [hive.events.fsm :as fsm]))

;; =============================================================================
;; Mock Transport & Timer
;; =============================================================================

(defn- mock-transport
  "Mock ITransport backed by a segment queue.
   recv! pops from the queue; send! logs to sent-log atom.
   Returns {:transport <ITransport> :sent-log <atom>}."
  [recv-segments]
  (let [queue    (atom (vec recv-segments))
        sent-log (atom [])]
    {:transport
     (reify proto/ITransport
       (transport-id [_] :mock)
       (send! [_ data _opts]
         (swap! sent-log conj data)
         {:sent? true :bytes-written 0})
       (recv! [_ _opts]
         (let [seg (first @queue)]
           (swap! queue #(subvec % (min 1 (count %))))
           {:data seg :bytes-read 0}))
       (close! [_] nil)
       (open? [_] true))
     :sent-log sent-log}))

(defn- mock-timer
  "Mock ITimer that fires callbacks immediately (no real delay)."
  []
  (reify proto/ITimer
    (schedule! [_ _delay-ms callback]
      (callback)
      (fn [] nil))
    (cancel-all! [_] nil)))

;; =============================================================================
;; Test runner helper
;; =============================================================================

(defn- run-tcp
  "Run a complete TCP session with mock I/O.
   event: initial event keyword (:active-open, :passive-open)
   recv-segments: vector of segments the mock transport will return.
   Returns {:result <final-data> :sent-log <vec-of-sent-segments>}."
  [event recv-segments]
  (let [{:keys [transport sent-log]} (mock-transport recv-segments)
        timer     (mock-timer)
        tcp-fsm   (tcp/make-tcp-fsm {:msl-ms 1}) ;; 2ms TIME-WAIT for tests
        resources (proto/make-resources transport timer)
        data      (proto/initial-data tcp-fsm {:event event})
        result    (fsm/run (proto/compiled tcp-fsm) resources {:data data})]
    {:result result :sent-log @sent-log}))

;; =============================================================================
;; Connection lifecycle tests
;; =============================================================================

(deftest active-open-happy-path
  (testing "Active open: closed -> syn-sent -> established (full teardown)"
    (let [{:keys [result sent-log]}
          (run-tcp :active-open
            [;; SYN-SENT: peer responds with SYN+ACK
             {:type :syn+ack :seq-num 100}
             ;; ESTABLISHED: app issues close
             {:type :close}
             ;; FIN-WAIT-1: peer ACKs our FIN
             {:type :ack}
             ;; FIN-WAIT-2: peer sends FIN
             {:type :fin :seq-num 101}])]

      (is (:terminated? result)
          "Session should be terminated")

      (is (= [::tcp/closed ::tcp/syn-sent ::tcp/established
              ::tcp/fin-wait-1 ::tcp/fin-wait-2 ::tcp/time-wait
              ::tcp/closed]
             (:state-history result))
          "Should traverse active-open -> active-close path")

      ;; Verify sent segments: SYN, ACK (handshake), FIN (close), ACK (peer FIN)
      (is (= :syn (:type (first sent-log)))
          "First segment sent should be SYN")
      (is (= :ack (:type (second sent-log)))
          "Second segment should be ACK (completing handshake)"))))

(deftest passive-open-happy-path
  (testing "Passive open: closed -> listen -> syn-received -> established"
    (let [{:keys [result sent-log]}
          (run-tcp :passive-open
            [;; LISTEN: peer sends SYN
             {:type :syn :seq-num 200}
             ;; SYN-RECEIVED: peer sends ACK (handshake complete)
             {:type :ack}
             ;; ESTABLISHED: peer sends FIN (peer closes)
             {:type :fin :seq-num 201}
             ;; CLOSE-WAIT: app issues close
             {:type :close}
             ;; LAST-ACK: peer ACKs our FIN
             {:type :ack}])]

      (is (:terminated? result)
          "Session should be terminated")

      (is (= [::tcp/closed ::tcp/listen ::tcp/syn-received
              ::tcp/established ::tcp/close-wait ::tcp/last-ack
              ::tcp/closed]
             (:state-history result))
          "Should traverse passive-open -> passive-close path")

      ;; First sent segment should be SYN+ACK (response to SYN)
      (is (= :syn+ack (:type (first sent-log)))
          "Should respond to SYN with SYN+ACK")

      ;; Should have ACK for peer's FIN and our own FIN
      (let [seg-types (mapv :type sent-log)]
        (is (some #{:fin} seg-types)
            "Should send FIN during close")))))

(deftest active-close-path
  (testing "Active close: established -> fin-wait-1 -> fin-wait-2 -> time-wait -> closed"
    (let [{:keys [result]}
          (run-tcp :active-open
            [{:type :syn+ack :seq-num 100}
             {:type :close}              ;; App closes from ESTABLISHED
             {:type :ack}                ;; FIN-WAIT-1: FIN acked
             {:type :fin :seq-num 101}]) ;; FIN-WAIT-2: peer FIN
          history (:state-history result)]

      (is (:terminated? result))

      ;; Verify the close sequence
      (is (some #{::tcp/fin-wait-1} history)
          "Should pass through FIN-WAIT-1")
      (is (some #{::tcp/fin-wait-2} history)
          "Should pass through FIN-WAIT-2")
      (is (some #{::tcp/time-wait} history)
          "Should pass through TIME-WAIT"))))

(deftest simultaneous-close
  (testing "Simultaneous close: established -> fin-wait-1 -> closing -> time-wait -> closed"
    (let [{:keys [result sent-log]}
          (run-tcp :active-open
            [{:type :syn+ack :seq-num 100}
             {:type :close}              ;; App closes from ESTABLISHED
             {:type :fin :seq-num 101}   ;; FIN-WAIT-1: peer also sent FIN (simultaneous)
             {:type :ack}])]             ;; CLOSING: peer ACKs our FIN

      (is (:terminated? result))

      (is (= [::tcp/closed ::tcp/syn-sent ::tcp/established
              ::tcp/fin-wait-1 ::tcp/closing ::tcp/time-wait
              ::tcp/closed]
             (:state-history result))
          "Should traverse simultaneous-close path")

      ;; Should ACK the peer's FIN in FIN-WAIT-1
      (let [seg-types (mapv :type sent-log)]
        (is (some #{:ack} seg-types)
            "Should ACK peer's FIN")))))

;; =============================================================================
;; Protocol interface tests
;; =============================================================================

(deftest composable-states-test
  (testing "composable-states returns ::established -> :application slot"
    (let [tcp-fsm (tcp/make-tcp-fsm {})]
      (is (= {::tcp/established :application}
             (proto/composable-states tcp-fsm))
          "ESTABLISHED is the composable slot for TLS/HTTP sub-FSMs"))))

(deftest terminal-states-test
  (testing "terminal-states returns #{::closed}"
    (let [tcp-fsm (tcp/make-tcp-fsm {})]
      (is (= #{::tcp/closed}
             (proto/terminal-states tcp-fsm))))))

(deftest protocol-id-test
  (testing "protocol-id is :tcp"
    (let [tcp-fsm (tcp/make-tcp-fsm {})]
      (is (= :tcp (proto/protocol-id tcp-fsm))))))

(deftest fsm-spec-is-data
  (testing "fsm-spec returns a map with :fsm key containing all TCP states"
    (let [tcp-fsm (tcp/make-tcp-fsm {})
          spec    (proto/fsm-spec tcp-fsm)
          states  (keys (:fsm spec))]
      (is (map? spec))
      (is (contains? spec :fsm))
      ;; All 11 TCP states + ::fsm/start
      (is (some #{::tcp/closed} states))
      (is (some #{::tcp/listen} states))
      (is (some #{::tcp/syn-sent} states))
      (is (some #{::tcp/syn-received} states))
      (is (some #{::tcp/established} states))
      (is (some #{::tcp/fin-wait-1} states))
      (is (some #{::tcp/fin-wait-2} states))
      (is (some #{::tcp/close-wait} states))
      (is (some #{::tcp/closing} states))
      (is (some #{::tcp/last-ack} states))
      (is (some #{::tcp/time-wait} states)))))

(deftest initial-data-test
  (testing "initial-data merges session opts over defaults"
    (let [tcp-fsm (tcp/make-tcp-fsm {:msl-ms 5000})
          data    (proto/initial-data tcp-fsm {:event :active-open :src-port 12345})]
      (is (= 0 (:seq-num data)))
      (is (= 0 (:ack-num data)))
      (is (= :active-open (:event data)))
      (is (= 12345 (:src-port data)))
      (is (= 10000 (:two-msl-ms data))
          "2MSL should be 2 * msl-ms")
      (is (vector? (:state-history data))))))
