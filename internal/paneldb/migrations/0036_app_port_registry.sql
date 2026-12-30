-- Prevent cross-tenant loopback port collisions and duplicate runtime unit names per account.
CREATE UNIQUE INDEX IF NOT EXISTS app_deployments_runtime_name_uidx
    ON public.app_deployments (account_id, name)
    WHERE kind <> 'cms';

CREATE OR REPLACE FUNCTION public.node_used_app_ports(p_node_id uuid)
RETURNS TABLE (port integer)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
    SELECT d.port
      FROM public.app_deployments d
      JOIN public.accounts a ON a.id = d.account_id
     WHERE a.node_id = p_node_id
       AND a.deleted_at IS NULL
       AND d.port > 0
    UNION
    SELECT dom.app_port AS port
      FROM public.domains dom
      JOIN public.accounts a ON a.id = dom.account_id
     WHERE a.node_id = p_node_id
       AND a.deleted_at IS NULL
       AND dom.deleted_at IS NULL
       AND dom.app_port > 0;
$$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT EXECUTE ON FUNCTION public.node_used_app_ports(uuid) TO panel_app;
    END IF;
END $$;
