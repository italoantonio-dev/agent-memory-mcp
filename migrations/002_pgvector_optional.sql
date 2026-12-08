-- OPTIONAL DRAFT: requires explicit PostgreSQL/pgvector compatibility,
-- extension privilege, embedding model/license/dimension, and data approval.
-- Deliberately defines no ANN index; begin with exact search and benchmark first.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE memory.embedding_models (
  embedding_model_id uuid PRIMARY KEY,
  provider text NOT NULL,
  model_name text NOT NULL,
  model_version text NOT NULL,
  dimensions integer NOT NULL CHECK (dimensions > 0),
  license_or_terms text NOT NULL,
  configuration jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, model_name, model_version)
);

CREATE TABLE memory.memory_chunks (
  chunk_id uuid PRIMARY KEY,
  item_id uuid NOT NULL,
  version_id uuid NOT NULL,
  owner_principal_id text NOT NULL,
  chunk_no integer NOT NULL CHECK (chunk_no >= 0),
  chunk_text text NOT NULL,
  content_sha256 char(64) NOT NULL,
  chunking_profile text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (version_id, chunk_no),
  FOREIGN KEY (version_id, item_id, owner_principal_id)
    REFERENCES memory.memory_item_versions(version_id, item_id, owner_principal_id)
);

-- Unconstrained vector dimension because model choice remains pending.
CREATE TABLE memory.memory_embeddings (
  embedding_id uuid PRIMARY KEY,
  chunk_id uuid NOT NULL REFERENCES memory.memory_chunks(chunk_id),
  owner_principal_id text NOT NULL,
  embedding_model_id uuid NOT NULL REFERENCES memory.embedding_models(embedding_model_id),
  dimensions integer NOT NULL CHECK (dimensions > 0),
  embedding vector NOT NULL,
  content_sha256 char(64) NOT NULL,
  index_state text NOT NULL DEFAULT 'pending' CHECK (index_state IN ('pending', 'ready', 'stale', 'failed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK (vector_dims(embedding) = dimensions)
);
CREATE INDEX memory_chunks_item_version_idx ON memory.memory_chunks(item_id, version_id, chunk_no);

CREATE OR REPLACE FUNCTION memory.check_embedding_dimensions()
RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE model_dimensions integer;
BEGIN
  SELECT dimensions INTO model_dimensions FROM memory.embedding_models
    WHERE embedding_model_id = NEW.embedding_model_id;
  IF model_dimensions IS NULL OR model_dimensions <> NEW.dimensions THEN
    RAISE EXCEPTION 'embedding dimension does not match registered model';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER memory_embedding_dimension_guard
  BEFORE INSERT OR UPDATE ON memory.memory_embeddings
  FOR EACH ROW EXECUTE FUNCTION memory.check_embedding_dimensions();

ALTER TABLE memory.memory_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_chunks_read_authorized_item ON memory.memory_chunks FOR SELECT
  USING (EXISTS (SELECT 1 FROM memory.memory_items item WHERE item.item_id = memory_chunks.item_id));
CREATE POLICY memory_chunks_write_owner ON memory.memory_chunks FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id());

ALTER TABLE memory.memory_embeddings ENABLE ROW LEVEL SECURITY;
ALTER TABLE memory.memory_embeddings FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_embeddings_read_authorized_item ON memory.memory_embeddings FOR SELECT
  USING (owner_principal_id = memory.current_principal_id() OR EXISTS (
    SELECT 1 FROM memory.memory_chunks chunk JOIN memory.memory_items item USING (item_id)
    WHERE chunk.chunk_id = memory_embeddings.chunk_id
  ));
CREATE POLICY memory_embeddings_write_owner ON memory.memory_embeddings FOR INSERT
  WITH CHECK (owner_principal_id = memory.current_principal_id());
