//! Ordered routing evaluation, separate from graph selection and handler construction.

#[cfg(test)]
mod tests;

use std::net::{IpAddr, SocketAddr};
use xray_config::{Network, RouteContext, RoutingConfig, RoutingDomainStrategy, RoutingRuleTarget};
use xray_routing::Target;
use xray_transport::DnsResolver;

use super::{target_domain, target_ip, target_network};
use crate::CoreError;

// Bound rule-by-address work even for an injected platform resolver. Never
// silently truncate the answer: a discarded address could change the route.
const MAX_IP_ON_DEMAND_ADDRESSES: usize = 256;

/// Routes `target`. `original_ip` is the destination IP a `routeOnly`
/// sniffed domain stands in for: as Xray-core keeps it in `ob.Target` beside
/// `ob.RouteTarget`, rules see both the domain and that IP. Under
/// `IPOnDemand` the addresses of the domain replace it, and it is left only
/// when the lookup fails. Under `IPIfNonMatch` the rules see it first, and
/// the addresses of the domain only when no rule matched.
pub(super) async fn select_routed_target_with_resolver<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target: &Target,
    original_ip: Option<&IpAddr>,
    dns_resolver: &dyn DnsResolver,
) -> Result<Option<&'a RoutingRuleTarget>, CoreError> {
    let original_ip = target_domain(target).and(original_ip);
    let identity = resolve_process(
        routing,
        route,
        Some(target_network(target)),
        target_ip(target).or(original_ip),
        Some(target.port),
    );
    let route = route_with_process(route, identity.as_ref());
    if routing.domain_strategy == RoutingDomainStrategy::IpOnDemand {
        if let Some(domain) = target_domain(target) {
            return select_on_demand(routing, &route, domain, target, original_ip, dns_resolver)
                .await;
        }
    }

    if let Some(selected) = select_routed_target(
        routing,
        &route,
        target_domain(target),
        target_ip(target).or(original_ip),
        Some(target_network(target)),
        Some(target.port),
    ) {
        return Ok(Some(selected));
    }

    if routing.domain_strategy == RoutingDomainStrategy::IpIfNonMatch {
        if let Some(domain) = target_domain(target) {
            if let Ok(resolved) = dns_resolver.resolve_all(domain, target.port).await {
                return Ok(select_routed_target_with_resolved_ips(
                    routing,
                    &route,
                    Some(domain),
                    resolved.socket_addrs(),
                    Some(target_network(target)),
                    Some(target.port),
                ));
            }
        }
    }
    Ok(None)
}

async fn select_on_demand<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    domain: &str,
    target: &Target,
    original_ip: Option<&IpAddr>,
    dns_resolver: &dyn DnsResolver,
) -> Result<Option<&'a RoutingRuleTarget>, CoreError> {
    // None means not attempted; Some(None) remembers a failed lookup so later
    // IP rules cannot trigger a retry storm. The lookup stays on this future:
    // cancellation drops it and the caller retains one policy revision. A
    // failed lookup leaves the original IP of a `routeOnly` flow, as
    // Xray-core's `ResolvableContext` falls back to the target's own IPs.
    let mut resolution = None;
    for rule in &routing.rules {
        // Xray-core v26.10.31's BuildCondition checks these before the
        // destination IP, then the source and local IPs, then the domain. A
        // later mismatch in a combined rule must not suppress its DNS lookup.
        // An earlier matching domain-only rule still wins.
        if !rule.matches_local_os()
            || !rule.matches_inbound(route.inbound_tag)
            || !rule.matches_network(Some(target_network(target)))
            || !rule.matches_protocol(route.protocol)
            || !rule.matches_port(Some(target.port))
            || !rule.origin.matches_ports_and_user(route)
            || !rule.matches_process_identity(
                route.process,
                route.process_path,
                route.process_is_self,
            )
            || !rule.matches_attributes(route.attributes)
        {
            continue;
        }
        if rule.ip_matchers.is_some() {
            if resolution.is_none() {
                let resolved = dns_resolver.resolve_all(domain, target.port).await.ok();
                if resolved
                    .as_ref()
                    .is_some_and(|lookup| lookup.socket_addrs().len() > MAX_IP_ON_DEMAND_ADDRESSES)
                {
                    return Err(CoreError::RoutingDnsAddressLimitExceeded {
                        limit: MAX_IP_ON_DEMAND_ADDRESSES,
                    });
                }
                resolution = Some(resolved);
            }
            let matched = match resolution.as_ref().and_then(Option::as_ref) {
                Some(lookup) => lookup.ips().any(|ip| rule.matches_ip(Some(&ip))),
                None => original_ip.is_some_and(|ip| rule.matches_ip(Some(ip))),
            };
            if !matched {
                continue;
            }
        }
        if rule.origin.matches_ips(route) && rule.matches_domain(Some(domain)) {
            return Ok(Some(&rule.target));
        }
    }
    Ok(None)
}

pub(super) fn select_routed_target<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target_domain: Option<&str>,
    target_ip: Option<&IpAddr>,
    target_network: Option<Network>,
    target_port: Option<u16>,
) -> Option<&'a RoutingRuleTarget> {
    let identity = resolve_process(routing, route, target_network, target_ip, target_port);
    let route = route_with_process(route, identity.as_ref());
    routing
        .rules
        .iter()
        .find(|rule| {
            rule.matches_route(
                &route,
                target_domain,
                target_ip,
                target_network,
                target_port,
            )
        })
        .map(|rule| &rule.target)
}

pub(super) fn select_routed_target_with_resolved_ips<'a>(
    routing: &'a RoutingConfig,
    route: &RouteContext<'_>,
    target_domain: Option<&str>,
    target_addrs: &[SocketAddr],
    target_network: Option<Network>,
    target_port: Option<u16>,
) -> Option<&'a RoutingRuleTarget> {
    let identity = resolve_process(routing, route, target_network, None, target_port);
    let route = route_with_process(route, identity.as_ref());
    routing
        .rules
        .iter()
        .find(|rule| {
            target_addrs.iter().any(|target_addr| {
                rule.matches_route(
                    &route,
                    target_domain,
                    Some(&target_addr.ip()),
                    target_network,
                    target_port,
                )
            })
        })
        .map(|rule| &rule.target)
}

/// The routing context with a looked-up owner applied, if the flow did not
/// already carry one.
fn route_with_process<'a>(
    route: &RouteContext<'a>,
    identity: Option<&'a crate::process::ProcessIdentity>,
) -> RouteContext<'a> {
    match identity {
        Some(identity) if route.process.is_none() => RouteContext {
            process: Some(identity.name.as_str()),
            process_path: identity.abs_path.as_deref(),
            process_is_self: identity.is_self,
            ..*route
        },
        _ => *route,
    }
}

/// `ProcessNameMatcher.Apply`: when the rules have a `process` condition and
/// the flow did not already name its owner (a bridge reporting one, or a
/// caller that set it), look the owner up once and route with it. An owner
/// that cannot be found leaves the flow unnamed, matching no process rule, as
/// Go's finder error makes the matcher return false.
fn resolve_process(
    routing: &RoutingConfig,
    route: &RouteContext<'_>,
    target_network: Option<Network>,
    target_ip: Option<&IpAddr>,
    target_port: Option<u16>,
) -> Option<crate::process::ProcessIdentity> {
    if route.process.is_some() {
        return None;
    }
    if !routing
        .rules
        .iter()
        .any(|rule| !rule.origin.process.is_empty())
    {
        return None;
    }
    let source = route.source?;
    let network = match target_network? {
        Network::Tcp => "tcp",
        Network::Udp => "udp",
    };
    let target = match (target_ip, target_port) {
        (Some(ip), Some(port)) => Some(SocketAddr::new(*ip, port)),
        _ => None,
    };
    crate::process::lookup(network, source, target)
}
