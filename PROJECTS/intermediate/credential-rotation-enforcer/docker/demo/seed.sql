-- ©AngelaMos | 2026
-- seed.sql

-- One credential for each rotator, old enough to be overdue at once. psql gets the directory with
-- the demo's files as :dir.

INSERT INTO credentials (external_id, kind, name, tags, created_at) VALUES
  ('demo-env-file', 'EnvFile', 'demo-api-key',
   jsonb_build_object('path', :'dir' || '/app.env', 'key', 'API_KEY'),
   now() - interval '1 hour'),
  ('demo-aws', 'AwsSecretsmgr', 'demo-signing-key',
   jsonb_build_object('secret_arn', 'cre-demo/signing-key'),
   now() - interval '1 hour'),
  ('demo-vault', 'VaultDynamic', 'demo-database-login',
   jsonb_build_object('role_path', 'database/creds/app', 'deliver_to', :'dir' || '/database-login.json'),
   now() - interval '1 hour'),
  ('demo-github', 'GithubPat', 'demo-deploy-token',
   jsonb_build_object('name', 'deploy-bot', 'scopes', '["repo"]', 'deliver_to', :'dir' || '/github-token'),
   now() - interval '1 hour')
ON CONFLICT (kind, external_id) DO NOTHING;
