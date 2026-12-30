-- 0039_watchdog_pushover.sql: Pushover phone notification channel support + Argos Watchdog config & incidents

DO $$
DECLARE
    c text;
BEGIN
    SELECT conname INTO c
      FROM pg_constraint
     WHERE conrelid = 'public.notification_channels'::regclass
       AND contype = 'c'
       AND pg_get_constraintdef(oid) ILIKE '%kind%';
    IF c IS NOT NULL THEN
        EXECUTE format('ALTER TABLE public.notification_channels DROP CONSTRAINT %I', c);
    END IF;
    ALTER TABLE public.notification_channels
        ADD CONSTRAINT notification_channels_kind_check
        CHECK (kind IN ('smtp', 'webhook', 'telegram', 'slack', 'pushover'));
END $$;

CREATE TABLE IF NOT EXISTS public.watchdog_settings (
    id                    smallint PRIMARY KEY CHECK (id = 1),
    enabled               boolean NOT NULL DEFAULT true,
    auto_repair           boolean NOT NULL DEFAULT true,
    check_interval_sec    integer NOT NULL DEFAULT 300 CHECK (check_interval_sec IN (300, 600, 900)),
    load_threshold        double precision NOT NULL DEFAULT 0 CHECK (load_threshold >= 0 AND load_threshold <= 1024),
    cpu_threshold_pct     integer NOT NULL DEFAULT 90 CHECK (cpu_threshold_pct BETWEEN 50 AND 100),
    mem_threshold_pct     integer NOT NULL DEFAULT 90 CHECK (mem_threshold_pct BETWEEN 50 AND 100),
    disk_threshold_pct    integer NOT NULL DEFAULT 85 CHECK (disk_threshold_pct BETWEEN 50 AND 99),
    tmp_threshold_pct     integer NOT NULL DEFAULT 85 CHECK (tmp_threshold_pct BETWEEN 50 AND 99),
    tmp_cleanup_age_hours integer NOT NULL DEFAULT 24 CHECK (tmp_cleanup_age_hours BETWEEN 1 AND 720),
    updated_at            timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.watchdog_settings (id) VALUES (1)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.watchdog_incidents (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    node_id        uuid NOT NULL REFERENCES public.nodes(id) ON DELETE CASCADE,
    agent_event_id text NOT NULL,
    alert_type     text NOT NULL,
    severity       text NOT NULL CHECK (severity IN ('info', 'warning', 'critical')),
    target         text NOT NULL,
    summary        text NOT NULL,
    repair_action  text NOT NULL DEFAULT '',
    repaired       boolean NOT NULL DEFAULT false,
    occurred_at    timestamptz NOT NULL DEFAULT now(),
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (node_id, agent_event_id)
);

CREATE INDEX IF NOT EXISTS watchdog_incidents_occurred_idx
    ON public.watchdog_incidents (occurred_at DESC);

CREATE INDEX IF NOT EXISTS watchdog_incidents_node_idx
    ON public.watchdog_incidents (node_id, occurred_at DESC);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.watchdog_settings TO panel_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.watchdog_incidents TO panel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
        GRANT SELECT ON TABLE public.watchdog_settings TO panel_readonly;
        GRANT SELECT ON TABLE public.watchdog_incidents TO panel_readonly;
    END IF;
END $$;
