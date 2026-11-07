-- P2.4: cursor of the optional audit delivery to an external collector. Idempotent.
CREATE TABLE IF NOT EXISTS audit_forward_cursor (
  name varchar(32) NOT NULL,
  last_created_at timestamp(6) with time zone NOT NULL,
  last_id varchar(255) NOT NULL,
  CONSTRAINT pk_audit_forward_cursor PRIMARY KEY (name)
);
COMMENT ON TABLE audit_forward_cursor IS 'Hasta dónde se ha entregado la auditoría al colector externo';
