-- Non-human identities (service accounts, tokens, AI agents) ranked by risk: no owner, stale, and total granted risk.
select p.principal_id, p.kind, p.is_ai_agent, p.owner, p.last_seen,
       p.owner is null as ownerless,
       p.last_seen < cast('{{ var("as_of") }}' as timestamp) - interval '{{ var("stale_days") }}' day as stale,
       coalesce(sum(g.risk_score), 0) as total_risk,
       count(g.grant_id) filter (where g.risk_tier in ('high', 'critical')) as high_risk_grants
from {{ ref('stg_principals') }} p
left join {{ ref('stg_grants') }} g using (principal_id)
where p.kind <> 'human'
group by all
