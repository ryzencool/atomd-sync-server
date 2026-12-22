-- After 0001_core.sql, on a disposable DB only.
BEGIN;
DO $$
DECLARE
    a uuid := gen_random_uuid(); b uuid := gen_random_uuid();
    d uuid := gen_random_uuid(); v uuid := gen_random_uuid();
    sid bytea := uuid_send(gen_random_uuid());
BEGIN
    INSERT INTO accounts(id,issuer,subject) VALUES (a,'test','a'),(b,'test','b');
    INSERT INTO devices(id,account_id) VALUES(d,a);
    INSERT INTO storage_accounts(account_id) VALUES(a);
    INSERT INTO vaults(id,sync_vault_id,billing_account_id,region) VALUES(v,sid,a,'cn');
    INSERT INTO vault_members(vault_id,account_id,role) VALUES(v,a,'owner'),(v,b,'viewer');
    BEGIN
        UPDATE vault_members SET role='owner' WHERE account_id=b;
        RAISE EXCEPTION 'duplicate owner';
    EXCEPTION WHEN unique_violation THEN NULL; END;
    INSERT INTO vault_heads(vault_id,sync_device_id,account_id,device_id,encrypted_device_record)
        VALUES(v,sid,a,d,'record');
    BEGIN
        UPDATE vault_heads SET account_id=b WHERE device_id=d;
        RAISE EXCEPTION 'cross-account device';
    EXCEPTION WHEN foreign_key_violation THEN NULL; END;
    UPDATE vault_heads SET encrypted_head='head',version=1 WHERE device_id=d;
    BEGIN
        INSERT INTO vault_records(vault_id,record_key,data) VALUES(v,'heads/abc','bypass');
        RAISE EXCEPTION 'head bypass';
    EXCEPTION WHEN check_violation THEN NULL; END;
    INSERT INTO storage_objects(vault_id,object_key,size_bytes,reservation_expires_at)
        SELECT v,k,500,now()+interval '5 min' FROM unnest(ARRAY['objects/ab/'||repeat('1',62),
            'packs/'||repeat('2',32),'packs/'||repeat('2',32)||'.idx']) k;
    BEGIN
        UPDATE storage_objects SET status='ready' WHERE vault_id=v;
        RAISE EXCEPTION 'incomplete upload';
    EXCEPTION WHEN check_violation THEN NULL; END;
    UPDATE storage_objects SET status='ready',completed_at=now(),reservation_expires_at=NULL WHERE vault_id=v;
END $$;
ROLLBACK;
