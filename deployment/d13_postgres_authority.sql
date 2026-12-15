-- Disposable PostgreSQL authority experiment. Run once in a fresh database.
-- All currency values are fabricated; no provider or external execution.
BEGIN;
CREATE ROLE qe_money_owner NOLOGIN;
CREATE ROLE qe_money_control NOLOGIN;
CREATE ROLE qe_broker_a NOLOGIN;
CREATE ROLE qe_broker_b NOLOGIN;
CREATE ROLE qe_money_audit NOLOGIN;
CREATE ROLE qe_worker NOLOGIN;
CREATE SCHEMA qe_money AUTHORIZATION qe_money_owner;
REVOKE ALL ON SCHEMA qe_money FROM PUBLIC;
SET ROLE qe_money_owner;
ALTER DEFAULT PRIVILEGES IN SCHEMA qe_money REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
CREATE TABLE qe_money.authority (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch bigint NOT NULL CHECK (epoch > 0),
    active_principal name NOT NULL CHECK (active_principal IN ('qe_broker_a','qe_broker_b')),
    encumbered bigint NOT NULL CHECK (encumbered >= 0),
    frozen boolean NOT NULL DEFAULT false
);
INSERT INTO qe_money.authority VALUES (true, 1, 'qe_broker_a', 0, false);
CREATE TABLE qe_money.reservation (
    task text PRIMARY KEY CHECK (task IN ('fixture-a','fixture-b','fixture-c','fixture-d')),
    principal name NOT NULL,
    epoch bigint NOT NULL CHECK (epoch > 0),
    reserved bigint NOT NULL CHECK (reserved = 15000)
);
CREATE TABLE qe_money.handover (
    epoch bigint PRIMARY KEY CHECK (epoch > 1),
    old_principal name NOT NULL,
    new_principal name NOT NULL,
    CHECK (old_principal <> new_principal)
);
CREATE TABLE qe_money.outcome (
    task text PRIMARY KEY REFERENCES qe_money.reservation(task),
    invoice_id text UNIQUE,
    measured bigint,
    recomputed bigint,
    liability bigint NOT NULL CHECK (liability >= 15000),
    status text NOT NULL CHECK (status IN ('RECONCILED_FIXTURE','UNCERTAIN','DISCREPANCY')),
    CHECK ((status = 'UNCERTAIN' AND invoice_id IS NULL AND measured IS NULL AND recomputed IS NULL)
        OR (status <> 'UNCERTAIN' AND invoice_id IS NOT NULL AND measured IS NOT NULL AND recomputed IS NOT NULL))
);
CREATE FUNCTION qe_money.reserve(p_epoch bigint, p_task text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE a qe_money.authority%ROWTYPE;
BEGIN
    SELECT * INTO STRICT a FROM qe_money.authority WHERE singleton FOR UPDATE;
    IF session_user <> a.active_principal OR p_epoch IS DISTINCT FROM a.epoch
        OR a.frozen OR p_task IS NULL OR p_task NOT IN ('fixture-a','fixture-b','fixture-c','fixture-d')
        OR a.encumbered > 15000
        OR EXISTS (SELECT 1 FROM qe_money.reservation WHERE task = p_task)
        OR (SELECT count(*) FROM qe_money.reservation) >= 2 THEN
        RAISE EXCEPTION 'reservation denied' USING ERRCODE = '42501';
    END IF;
    INSERT INTO qe_money.reservation VALUES (p_task, session_user, a.epoch, 15000);
    UPDATE qe_money.authority SET encumbered = encumbered + 15000 WHERE singleton;
    RETURN 'RESERVED_FIXTURE_ONLY';
END
$$;
CREATE FUNCTION qe_money.switch_broker(p_epoch bigint, p_next name) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE a qe_money.authority%ROWTYPE;
BEGIN
    SELECT * INTO STRICT a FROM qe_money.authority WHERE singleton FOR UPDATE;
    IF session_user <> 'qe_money_control' OR p_epoch IS DISTINCT FROM a.epoch
        OR p_next IS NULL OR p_next NOT IN ('qe_broker_a','qe_broker_b')
        OR p_next = a.active_principal OR a.epoch = 9223372036854775807 THEN
        RAISE EXCEPTION 'handover denied' USING ERRCODE = '42501';
    END IF;
    INSERT INTO qe_money.handover VALUES (a.epoch + 1, a.active_principal, p_next);
    UPDATE qe_money.authority SET epoch = epoch + 1, active_principal = p_next WHERE singleton;
    RETURN a.epoch + 1;
END
$$;
CREATE FUNCTION qe_money.settle_fixture(p_task text, p_invoice text, p_input bigint, p_output bigint,
                                        p_extra bigint, p_measured bigint) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE a qe_money.authority%ROWTYPE;
        cost bigint;
        liability bigint;
        disposition text;
BEGIN
    SELECT * INTO STRICT a FROM qe_money.authority WHERE singleton FOR UPDATE;
    IF session_user <> 'qe_money_audit' OR p_task IS NULL
        OR NOT EXISTS (SELECT 1 FROM qe_money.reservation WHERE task=p_task)
        OR EXISTS (SELECT 1 FROM qe_money.outcome WHERE task=p_task) THEN
        RAISE EXCEPTION 'settlement denied' USING ERRCODE = '42501';
    END IF;
    IF p_invoice IS NULL AND p_input IS NULL AND p_output IS NULL AND p_extra IS NULL AND p_measured IS NULL THEN
        disposition := 'UNCERTAIN';
        liability := 15000;
    ELSE
        IF p_invoice IS NULL OR p_invoice !~ '^[a-zA-Z0-9_-]{1,64}$'
            OR p_input IS NULL OR p_input NOT BETWEEN 0 AND 1000000
            OR p_output IS NULL OR p_output NOT BETWEEN 0 AND 1000000
            OR p_extra IS NULL OR p_extra NOT BETWEEN 0 AND 1000000000
            OR p_measured IS NULL OR p_measured NOT BETWEEN 0 AND 1000000000
            OR EXISTS (SELECT 1 FROM qe_money.outcome WHERE invoice_id=p_invoice) THEN
            RAISE EXCEPTION 'invoice denied' USING ERRCODE = '42501';
        END IF;
        cost := (p_input*2000001+999999)/1000000 + (p_output*10000001+999999)/1000000 + p_extra;
        liability := greatest(15000,p_measured,cost);
        IF p_input>2000 OR p_output>1000 OR p_extra>998 OR p_measured<>cost OR liability>15000 THEN
            disposition := 'DISCREPANCY';
        ELSE
            disposition := 'RECONCILED_FIXTURE';
        END IF;
    END IF;
    INSERT INTO qe_money.outcome VALUES (p_task,p_invoice,p_measured,cost,liability,disposition);
    UPDATE qe_money.authority SET encumbered=encumbered+liability-15000,
        frozen=frozen OR disposition<>'RECONCILED_FIXTURE' WHERE singleton;
    RETURN disposition;
END
$$;
CREATE FUNCTION qe_money.snapshot() RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT jsonb_build_object('epoch',epoch,'active_principal',active_principal,
        'encumbered_micros',encumbered,'frozen',frozen,'fixture_cap_micros',30000,
        'over_cap_micros',greatest(0,encumbered-30000),
        'reservations',(SELECT count(*) FROM qe_money.reservation),
        'outcomes',(SELECT count(*) FROM qe_money.outcome),
        'unresolved',(SELECT count(*) FROM qe_money.reservation r WHERE NOT EXISTS
            (SELECT 1 FROM qe_money.outcome o WHERE o.task=r.task)),
        'handovers',(SELECT count(*) FROM qe_money.handover))
    FROM qe_money.authority WHERE singleton
$$;
RESET ROLE;
REVOKE ALL ON ALL TABLES IN SCHEMA qe_money FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA qe_money FROM PUBLIC;
GRANT USAGE ON SCHEMA qe_money TO qe_broker_a,qe_broker_b,qe_money_control,qe_money_audit;
GRANT EXECUTE ON FUNCTION qe_money.reserve(bigint,text) TO qe_broker_a,qe_broker_b;
GRANT EXECUTE ON FUNCTION qe_money.switch_broker(bigint,name) TO qe_money_control;
GRANT EXECUTE ON FUNCTION qe_money.settle_fixture(text,text,bigint,bigint,bigint,bigint) TO qe_money_audit;
GRANT EXECUTE ON FUNCTION qe_money.snapshot() TO qe_money_audit,qe_money_control;
COMMIT;
