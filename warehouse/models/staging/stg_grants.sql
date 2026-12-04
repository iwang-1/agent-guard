select g.grant_id, g.principal_id, g.app, g.platform, g.scope, g.granted_at,
       coalesce(r.risk_tier, 'unknown') as risk_tier, coalesce(r.risk_score, 50) as risk_score
from {{ source('raw', 'raw_grants') }} g
left join {{ ref('scope_risk') }} r on r.scope = g.scope and r.platform = g.platform
