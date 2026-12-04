select principal_id, kind, nullif(trim(owner), '') as owner, last_seen, is_ai_agent
from {{ source('raw', 'raw_principals') }}
