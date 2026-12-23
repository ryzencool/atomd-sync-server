-- Storage from Dino ID entitlements (ATOMD_DINO_PRODUCT and the other
-- billing variables): the latest snapshot of an account's entitlements
-- in the product, kept by (issuer, subject) rather than by account, so
-- one that comes before the account's first sign-in is applied then.
-- `seq` is Dino ID's: a snapshot is applied only over an older one.
CREATE TABLE billing_snapshots (
    issuer text NOT NULL CHECK (issuer <> ''),
    subject text NOT NULL CHECK (subject <> ''),
    product text NOT NULL CHECK (product <> ''),
    seq bigint NOT NULL CHECK (seq > 0),
    -- The entitlements as JSON: [{key, until, params?}].
    snapshot text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, subject, product)
);

-- How far the changes feed has been read: one row (per issuer and
-- product, should either ever change).
CREATE TABLE billing_feed (
    issuer text NOT NULL CHECK (issuer <> ''),
    product text NOT NULL CHECK (product <> ''),
    after_seq bigint NOT NULL CHECK (after_seq >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (issuer, product)
);
