ALTER TABLE settings ADD COLUMN show_owner_only_metadata INTEGER NOT NULL DEFAULT 0 CHECK (show_owner_only_metadata IN (0, 1));
