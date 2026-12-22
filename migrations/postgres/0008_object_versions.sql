-- The version a versioned bucket keeps an object's bytes as, read when
-- the object is made ready. Download URLs name it, so whatever is later
-- written over the name, devices get these bytes. NULL: an unversioned
-- bucket, or files on disk.
ALTER TABLE storage_objects ADD COLUMN version_id text
    CHECK (length(version_id) BETWEEN 1 AND 1024);
