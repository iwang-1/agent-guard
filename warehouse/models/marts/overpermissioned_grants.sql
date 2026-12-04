-- High-risk scopes a principal holds but has not exercised within the unused window: candidates for least-privilege trimming.
with last_use as (
    select principal_id, app, scope_used, max(used_at) as last_used_at
    from {{ source('raw', 'raw_api_usage') }} group by 1, 2, 3
)
select g.grant_id, g.principal_id, p.kind, p.is_ai_agent, g.app, g.scope, g.risk_tier, g.risk_score, u.last_used_at,
       case when u.last_used_at is null then 'never used' else 'idle' end as reason
from {{ ref('stg_grants') }} g
join {{ ref('stg_principals') }} p using (principal_id)
left join last_use u on u.principal_id = g.principal_id and u.app = g.app and u.scope_used = g.scope
where g.risk_tier in ('high', 'critical', 'unknown')
  and (u.last_used_at is null or u.last_used_at < cast('{{ var("as_of") }}' as timestamp) - interval '{{ var("unused_days") }}' day)
