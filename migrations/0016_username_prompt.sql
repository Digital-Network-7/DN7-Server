-- Only an actual MiniApp enrollment triggers the optional first-WebApp
-- prompt. Later platform linking and user-selected wx names do not.
CREATE TABLE username_prompts (
    owner_id TEXT PRIMARY KEY REFERENCES address_profiles(owner_id) ON DELETE CASCADE
) STRICT;
INSERT INTO username_prompts
    SELECT owner_id FROM address_profiles WHERE mini_subject IS NOT NULL AND revision=1;
