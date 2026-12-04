-- Fails if any scope is missing from the risk catalogue (risk_tier = 'unknown'): new scopes must be classified before shipping.
select * from {{ ref('stg_grants') }} where risk_tier = 'unknown'
