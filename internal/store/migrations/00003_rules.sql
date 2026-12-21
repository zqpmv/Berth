-- +goose Up
-- Stage 4: per-site rules, directives, proxy tuning and the compiled
-- fragment (JSON, see model.SiteOptions). Snippets and raw global apps live
-- in the settings table (keys "snippets", "raw_apps").
ALTER TABLE sites ADD COLUMN options LONGTEXT NOT NULL DEFAULT '{}' AFTER upstreams;

-- +goose Down
ALTER TABLE sites DROP COLUMN options;
