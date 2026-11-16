-- Seed idempotente de escopo e inventario inicial (NCSC-NL / dutch-domains)
-- Regras de dominio em company_scope normalizam para o apex registravel (cs.domain),
-- atribuindo o apex e todos os subdominios (*.apex.nl) via assets.root_domain = cs.domain.
-- Gerado por: cmd/import-dutch-domains

BEGIN;

DO $$
DECLARE
    v_company_id BIGINT;
BEGIN
    INSERT INTO companies (name, nkey)
    VALUES ('NCSC-NL', 'ncsc-nl')
    ON CONFLICT (nkey) DO UPDATE SET
        name       = EXCLUDED.name,
        updated_at = now()
    RETURNING id INTO v_company_id;

    -- 1. Regras de escopo por dominio registravel (cobre apex.nl e *.apex.nl)
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'belastingdienst.nl', '*.belastingdienst.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'cbs.nl', '*.cbs.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'defensie.nl', '*.defensie.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'digid.nl', '*.digid.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'duo.nl', '*.duo.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'knmi.nl', '*.knmi.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'logius.nl', '*.logius.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'mijnoverheid.nl', '*.mijnoverheid.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'ncsc.nl', '*.ncsc.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'overheid.nl', '*.overheid.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'politie.nl', '*.politie.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'rechtspraak.nl', '*.rechtspraak.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'rijksoverheid.nl', '*.rijksoverheid.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'rivm.nl', '*.rivm.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'rvo.nl', '*.rvo.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'svb.nl', '*.svb.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;
    INSERT INTO company_scope (company_id, kind, domain, raw, reason) VALUES (v_company_id, 'domain', 'uwv.nl', '*.uwv.nl', 'NCSC-NL Coordinated Vulnerability Disclosure (Rijksoverheid / dutch-domains)') ON CONFLICT ON CONSTRAINT uq_sv2_domain DO NOTHING;

    -- 2. Ativos iniciais de inventario (root_domain)
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'belastingdienst.nl', 'belastingdienst.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'cbs.nl', 'cbs.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'defensie.nl', 'defensie.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'digid.nl', 'digid.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'duo.nl', 'duo.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'knmi.nl', 'knmi.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'logius.nl', 'logius.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'mijnoverheid.nl', 'mijnoverheid.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'ncsc.nl', 'ncsc.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'overheid.nl', 'overheid.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'politie.nl', 'politie.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'rechtspraak.nl', 'rechtspraak.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'rijksoverheid.nl', 'rijksoverheid.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'rivm.nl', 'rivm.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'rvo.nl', 'rvo.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'svb.nl', 'svb.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
    INSERT INTO assets (type, domain, root_domain, company_id, company_source)
    VALUES ('root_domain', 'uwv.nl', 'uwv.nl', v_company_id, 'scope')
    ON CONFLICT (domain) WHERE type = 'root_domain' DO UPDATE SET
        company_id = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN assets.company_id
            ELSE EXCLUDED.company_id
        END,
        company_source = CASE
            WHEN assets.company_source = 'explicit' AND assets.company_id IS NOT NULL THEN 'explicit'
            ELSE 'scope'
        END,
        last_seen = now();
END $$;

COMMIT;
