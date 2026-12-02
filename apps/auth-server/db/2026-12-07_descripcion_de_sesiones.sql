-- Nombre opcional que la persona da a una sesión de navegador para reconocerla
-- (por ejemplo «Portátil de casa»). Aditiva: la versión anterior la ignora.
ALTER TABLE oidc_op_session ADD COLUMN IF NOT EXISTS description varchar(80);
COMMENT ON COLUMN oidc_op_session.description IS 'Nombre que la persona da a la sesión (texto libre, opcional).';
