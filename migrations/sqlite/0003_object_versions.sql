-- migrations/postgres/0008_object_versions.sql for SQLite.
ALTER TABLE storage_objects ADD COLUMN version_id TEXT
    CHECK (length(version_id) BETWEEN 1 AND 1024);
