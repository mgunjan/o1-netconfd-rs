//! Executable 6G Non-Terrestrial Network (NTN) orbital mechanics & eclipse autonomy engine
//! and 6G Integrated Sensing and Communications (ISAC) OFDM radar / PRB conservation engine.
//!
//! All schemas served by this module sit in explicit author-owned namespaces:
//!   - `urn:mgunjan:o1-netconfd-rs:6g-ntn` (`yang/mgunjan-6g-ntn@2026-11-29.yang`)
//!   - `urn:mgunjan:o1-netconfd-rs:6g-isac` (`yang/mgunjan-6g-isac@2026-11-29.yang`)
//!
//! Every operational leaf exposed over RFC 8526 NMDA `<get-data>` is computed from closed-form
//! spherical-Earth Keplerian pass geometry and monostatic/bistatic OFDM waveform equations, and
//! two-phase southbound `validate()` enforces orbital regime bounds and comm-sensing PRB SLAs
//! prior to durable `redb` ACID commit.

use crate::datastore::{
    DatastoreEngine, ManagedFunctionKind, NetconfError, ObjectEdit, WriteMeta, WriterOrigin,
};
use crate::southbound::{
    IsacOperationalTelemetry, LocalRadioSimulator, NtnOperationalTelemetry, OperationalStateEntry,
    SouthboundChangeItem, SouthboundSubscriber, SouthboundTxRequest,
};
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Mean spherical Earth radius in km (WGS-84 volumetric mean).
pub const EARTH_RADIUS_KM: f64 = 6371.0;
/// Earth standard gravitational parameter mu = G * M_E in km^3 / s^2.
pub const EARTH_MU_KM3_S2: f64 = 398_600.4418;
/// Sidereal Earth rotation rate in rad / s.
pub const EARTH_OMEGA_RAD_S: f64 = 7.292_115_9e-5;
/// Speed of light in vacuum in km / s.
pub const LIGHT_SPEED_KM_S: f64 = 299_792.458;
/// Speed of light in vacuum in m / s.
pub const LIGHT_SPEED_M_S: f64 = 299_792_458.0;
/// Reference Ka-band feeder-link carrier frequency (20 GHz) for NTN Doppler computation.
pub const KA_FEEDER_CARRIER_HZ: f64 = 20.0e9;
/// Default coherent processing interval (CPI) in ms for OFDM Doppler/velocity estimation.
pub const DEFAULT_ISAC_CPI_MS: f64 = 20.0;
/// Default onboard battery SoC threshold (%) below which spacecraft autonomy sheds RAN payload in eclipse.
pub const ECLIPSE_AUTONOMY_SOC_THRESHOLD_PCT: u32 = 35;

/// Mutable per-satellite orbital pass state tracked by [`Physics6gSubscriber`].
#[derive(Debug, Clone, Copy)]
pub struct OrbitalPassState {
    /// Geocentric central pass angle theta in degrees (`0.0` = zenith overhead, `< 0` = approaching, `> 0` = receding).
    pub pass_angle_deg: f64,
    /// Whether the spacecraft is currently inside cylindrical Earth umbra eclipse.
    pub in_eclipse: bool,
    /// Current spacecraft lithium-ion bus state of charge (`0..=100`).
    pub battery_soc_pct: u32,
}

impl Default for OrbitalPassState {
    fn default() -> Self {
        Self {
            pass_angle_deg: -12.0,
            in_eclipse: false,
            battery_soc_pct: 92,
        }
    }
}

/// Closed-form spherical-Earth circular Keplerian pass telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct LeoPassTelemetry {
    pub elevation_deg: f64,
    pub slant_range_km: u32,
    pub rtt_ms: u32,
    pub doppler_shift_hz: i64,
    pub feeder_link_aos: bool,
    pub battery_soc_pct: u32,
}

impl LeoPassTelemetry {
    /// Compute exact horizon elevation angle, slant range, two-way propagation RTT, and Ka-band
    /// feeder-link Doppler shift from circular Keplerian orbit geometry:
    ///
    /// - Orbital radius: $r = R_E + h$
    /// - Slant range: $d(\theta) = \sqrt{R_E^2 + r^2 - 2 R_E r \cos\theta}$
    /// - Horizon elevation: $\text{el}(\theta) = \arcsin\!\left(\frac{r \cos\theta - R_E}{d(\theta)}\right)$
    /// - Radial range-rate: $\dot{d}(\theta) = \frac{R_E r \sin\theta}{d(\theta)} (\sqrt{\mu / r^3} - \omega_E)$
    /// - Carrier Doppler shift: $f_d = -\frac{\dot{d}}{c} f_c$
    pub fn compute(
        orbit_type: &str,
        altitude_km: u32,
        min_elevation_deg: u32,
        pass_angle_deg: f64,
        in_eclipse: bool,
        battery_soc_pct: u32,
    ) -> Self {
        let h = altitude_km.max(160) as f64;
        let r = EARTH_RADIUS_KM + h;
        let theta = pass_angle_deg.clamp(-89.0, 89.0).to_radians();

        let d_sq = EARTH_RADIUS_KM * EARTH_RADIUS_KM + r * r
            - 2.0 * EARTH_RADIUS_KM * r * theta.cos();
        let slant_km = d_sq.max(1.0).sqrt();

        let sin_el = ((r * theta.cos() - EARTH_RADIUS_KM) / slant_km).clamp(-1.0, 1.0);
        let elevation_deg = sin_el.asin().to_degrees();

        let rtt_ms = (((2.0 * slant_km) / LIGHT_SPEED_KM_S) * 1000.0)
            .ceil()
            .max(1.0) as u32;

        let omega_rel = if orbit_type.eq_ignore_ascii_case("GEO") {
            0.0
        } else {
            (EARTH_MU_KM3_S2 / (r * r * r)).sqrt() - EARTH_OMEGA_RAD_S
        };
        // theta < 0 means satellite is approaching zenith -> range is shrinking (range_rate < 0 -> positive Doppler)
        let range_rate_km_s = (EARTH_RADIUS_KM * r * theta.sin() / slant_km) * omega_rel;
        let doppler_shift_hz =
            ((-range_rate_km_s / LIGHT_SPEED_KM_S) * KA_FEEDER_CARRIER_HZ).round() as i64;

        let effective_soc = if in_eclipse {
            battery_soc_pct.min(100)
        } else {
            battery_soc_pct.clamp(15, 100)
        };

        Self {
            elevation_deg,
            slant_range_km: slant_km.round() as u32,
            rtt_ms,
            doppler_shift_hz,
            feeder_link_aos: elevation_deg >= (min_elevation_deg as f64),
            battery_soc_pct: effective_soc,
        }
    }

    pub fn to_operational(&self) -> NtnOperationalTelemetry {
        NtnOperationalTelemetry {
            feeder_link_state: if self.feeder_link_aos {
                "AOS_CONNECTED".to_string()
            } else {
                "LOS_BLACKOUT".to_string()
            },
            elevation_deg: format!("{:.1}", self.elevation_deg),
            slant_range_km: self.slant_range_km,
            rtt_ms: self.rtt_ms,
            doppler_shift_hz: format!("{:+}", self.doppler_shift_hz),
            battery_soc_pct: self.battery_soc_pct,
        }
    }
}

/// Closed-form OFDM Integrated Sensing and Communications (ISAC) waveform & comm-slice telemetry.
#[derive(Debug, Clone, PartialEq)]
pub struct IsacWaveformTelemetry {
    pub range_resolution_cm: u32,
    pub velocity_resolution_cms: u32,
    pub comm_dl_thp_mbps: f64,
    pub tracked_targets: u32,
}

impl IsacWaveformTelemetry {
    /// Compute monostatic/bistatic OFDM range resolution, coherent-CPI velocity resolution, and
    /// remaining eMBB downlink throughput under strict PRB conservation:
    ///
    /// - Peak spectral capacity (4x4 MIMO NR baseline): $R_{\text{peak}} = 8.45\text{ bps/Hz} \cdot B$
    /// - Sensing PRB fraction: $\alpha = \text{sensingPrbBudgetPct} / 100$
    /// - Effective sensing bandwidth: $B_{\text{eff}} = \alpha B$
    /// - Range resolution: $\Delta R = \frac{c}{2 B_{\text{eff}} \cos(\beta / 2)}$ ($\beta = 0^\circ$ monostatic, $60^\circ$ bistatic)
    /// - Velocity resolution: $\Delta v = \frac{c}{2 f_c T_{\text{cpi}}}$
    /// - Remaining communication DL throughput: $R_{\text{DL}} = R_{\text{peak}} (1 - \alpha)$
    pub fn compute(
        sensing_mode: &str,
        bandwidth_mhz: u32,
        carrier_freq_ghz: u32,
        sensing_prb_budget_pct: u32,
        cpi_ms: f64,
    ) -> Self {
        let bw_mhz = bandwidth_mhz.max(20) as f64;
        let peak_dl_mbps = bw_mhz * 8.45;
        let mode_upper = sensing_mode.to_ascii_uppercase();
        if mode_upper == "DISABLED" || sensing_prb_budget_pct == 0 {
            return Self {
                range_resolution_cm: 0,
                velocity_resolution_cms: 0,
                comm_dl_thp_mbps: peak_dl_mbps,
                tracked_targets: 0,
            };
        }

        let alpha = (sensing_prb_budget_pct.min(100) as f64) / 100.0;
        let b_eff_hz = (alpha * bw_mhz * 1.0e6).max(1.0e5);
        let bistatic_cos = if mode_upper == "BISTATIC" {
            30.0_f64.to_radians().cos() // beta = 60 deg bistatic geometry -> cos(beta/2) = 0.8660254
        } else {
            1.0
        };

        let delta_r_m = LIGHT_SPEED_M_S / (2.0 * b_eff_hz * bistatic_cos);
        let range_resolution_cm = (delta_r_m * 100.0).round().max(1.0) as u32;

        let fc_hz = (carrier_freq_ghz.max(1) as f64) * 1.0e9;
        let t_cpi_s = (cpi_ms.max(1.0)) / 1000.0;
        let delta_v_m_s = LIGHT_SPEED_M_S / (2.0 * fc_hz * t_cpi_s);
        let velocity_resolution_cms = (delta_v_m_s * 100.0).round().max(1.0) as u32;

        let comm_dl_thp_mbps = (peak_dl_mbps * (1.0 - alpha)).max(0.0);
        let tracked_targets = if mode_upper == "BISTATIC" { 5 } else { 3 };

        Self {
            range_resolution_cm,
            velocity_resolution_cms,
            comm_dl_thp_mbps,
            tracked_targets,
        }
    }

    pub fn to_operational(&self) -> IsacOperationalTelemetry {
        IsacOperationalTelemetry {
            range_resolution_cm: self.range_resolution_cm,
            velocity_resolution_cms: self.velocity_resolution_cms,
            comm_dl_thp_mbps: format!("{:.1}", self.comm_dl_thp_mbps),
            tracked_targets: self.tracked_targets,
        }
    }
}

/// Two-phase (`validate -> apply -> abort`) southbound subscriber combining O-DU/O-CU radio
/// fault-injection hooks with real 6G NTN orbital mechanics and 6G ISAC PRB admission control.
pub struct Physics6gSubscriber {
    radio: LocalRadioSimulator,
    max_sensing_prb_pct: u32,
    orbital_states: Mutex<BTreeMap<String, OrbitalPassState>>,
}

impl Default for Physics6gSubscriber {
    fn default() -> Self {
        Self::new()
    }
}

impl Physics6gSubscriber {
    pub fn new() -> Self {
        Self::with_max_sensing_prb_pct(50)
    }

    pub fn with_max_sensing_prb_pct(max_sensing_prb_pct: u32) -> Self {
        Self {
            radio: LocalRadioSimulator::new(),
            max_sensing_prb_pct,
            orbital_states: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn set_reject_validate_for(&self, obj_id: &str, reject: bool) {
        self.radio.set_reject_validate_for(obj_id, reject);
    }

    pub fn set_fail_apply_for(&self, obj_id: &str, fail: bool) {
        self.radio.set_fail_apply_for(obj_id, fail);
    }

    pub fn aborted_transactions(&self) -> Vec<(String, String)> {
        self.radio.aborted_transactions()
    }

    pub fn set_orbital_pass_state(&self, ntn_id: &str, state: OrbitalPassState) {
        if let Ok(mut map) = self.orbital_states.lock() {
            map.insert(ntn_id.to_string(), state);
        }
    }

    pub fn orbital_pass_state(&self, ntn_id: &str) -> OrbitalPassState {
        self.orbital_states
            .lock()
            .ok()
            .and_then(|m| m.get(ntn_id).copied())
            .unwrap_or_default()
    }

    fn validate_6g_item(&self, ch: &SouthboundChangeItem) -> Result<(), String> {
        match ch.kind {
            ManagedFunctionKind::NTNFunction => {
                let orbit = ch.orbit_type.as_deref().unwrap_or("LEO");
                if let Some(alt) = ch.altitude_km {
                    let valid_alt = match orbit {
                        "LEO" => (160..=2_000).contains(&alt),
                        "MEO" => (2_001..=35_000).contains(&alt),
                        "GEO" => (35_001..=36_500).contains(&alt),
                        _ => false,
                    };
                    if !valid_alt {
                        return Err(format!(
                            "6G NTN orbital constraint violation on '{}': altitudeKm={alt} is outside physical {orbit} regime",
                            ch.id
                        ));
                    }
                }
                if let Some(el) = ch.min_elevation_deg {
                    if !(5..=85).contains(&el) {
                        return Err(format!(
                            "6G NTN horizon mask violation on '{}': minElevationDeg={el} must be in 5..=85 deg",
                            ch.id
                        ));
                    }
                }
                Ok(())
            }
            ManagedFunctionKind::ISACFunction => {
                if let Some(pct) = ch.sensing_prb_budget_pct {
                    if pct > self.max_sensing_prb_pct {
                        return Err(format!(
                            "6G ISAC comm-SLA admission rejected on '{}': sensingPrbBudgetPct={pct}% exceeds max {}% PRB budget reserved to protect eMBB/URLLC",
                            ch.id, self.max_sensing_prb_pct
                        ));
                    }
                }
                if let Some(bw) = ch.bandwidth_mhz {
                    if !(20..=2_000).contains(&bw) {
                        return Err(format!(
                            "6G ISAC waveform constraint violation on '{}': bandwidthMhz={bw} must be in 20..=2000 MHz",
                            ch.id
                        ));
                    }
                }
                if let Some(fc) = ch.carrier_freq_ghz {
                    if !(1..=300).contains(&fc) {
                        return Err(format!(
                            "6G ISAC carrier constraint violation on '{}': carrierFreqGhz={fc} must be in 1..=300 GHz",
                            ch.id
                        ));
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn build_6g_operational_entry(&self, ch: &SouthboundChangeItem) -> OperationalStateEntry {
        let admin = ch.administrative_state.as_deref().unwrap_or("LOCKED");
        let mut entry = OperationalStateEntry::default_from_admin(ch.kind, &ch.id, admin);
        match ch.kind {
            ManagedFunctionKind::NTNFunction => {
                let orbit = ch.orbit_type.as_deref().unwrap_or("LEO");
                let alt = ch.altitude_km.unwrap_or(match orbit {
                    "GEO" => 35_786,
                    "MEO" => 8_062,
                    _ => 550,
                });
                let min_el = ch.min_elevation_deg.unwrap_or(10);
                let pass = self.orbital_pass_state(&ch.id);
                let telem = LeoPassTelemetry::compute(
                    orbit,
                    alt,
                    min_el,
                    pass.pass_angle_deg,
                    pass.in_eclipse,
                    pass.battery_soc_pct,
                );
                let unlocked_and_visible = admin == "UNLOCKED" && telem.feeder_link_aos;
                entry.operational_state = if unlocked_and_visible {
                    "ENABLED".to_string()
                } else {
                    "DISABLED".to_string()
                };
                entry.availability_status = if unlocked_and_visible {
                    "IN_SERVICE".to_string()
                } else {
                    "OFF_LINE".to_string()
                };
                entry.ntn = Some(telem.to_operational());
            }
            ManagedFunctionKind::ISACFunction => {
                let mode = ch.sensing_mode.as_deref().unwrap_or("MONOSTATIC");
                let bw = ch.bandwidth_mhz.unwrap_or(400);
                let fc = ch.carrier_freq_ghz.unwrap_or(28);
                let prb = if admin == "UNLOCKED" {
                    ch.sensing_prb_budget_pct.unwrap_or(25)
                } else {
                    0
                };
                let telem = IsacWaveformTelemetry::compute(
                    if admin == "UNLOCKED" { mode } else { "DISABLED" },
                    bw,
                    fc,
                    prb,
                    DEFAULT_ISAC_CPI_MS,
                );
                entry.isac = Some(telem.to_operational());
            }
            _ => {}
        }
        entry
    }
}

#[async_trait::async_trait]
impl SouthboundSubscriber for Physics6gSubscriber {
    async fn validate(&self, req: &SouthboundTxRequest) -> Result<(), String> {
        self.radio.validate(req).await?;
        for ch in &req.changes {
            self.validate_6g_item(ch)?;
        }
        Ok(())
    }

    async fn apply(&self, req: &SouthboundTxRequest) -> Result<Vec<OperationalStateEntry>, String> {
        let mut updates = self.radio.apply(req).await?;
        for ch in &req.changes {
            if matches!(
                ch.kind,
                ManagedFunctionKind::NTNFunction | ManagedFunctionKind::ISACFunction
            ) {
                let built = self.build_6g_operational_entry(ch);
                if let Some(existing) = updates
                    .iter_mut()
                    .find(|e| e.kind == ch.kind && e.id == ch.id)
                {
                    *existing = built;
                } else {
                    updates.push(built);
                }
            }
        }
        Ok(updates)
    }

    async fn abort(&self, tx_id: &str, reason: &str) {
        self.radio.abort(tx_id, reason).await;
    }
}

/// Advance an `NTNFunction`'s orbital pass geometry & eclipse battery state, triggering genuine
/// onboard spacecraft power-shedding (`WriterOrigin::SatObcAutonomy`) into `<running>` when the
/// satellite enters Earth umbra with `battery_soc_pct <= 35%`, and refreshing NMDA `<operational>`.
#[allow(clippy::too_many_arguments)]
pub async fn advance_leo_orbital_step(
    engine: &DatastoreEngine,
    subscriber: &Physics6gSubscriber,
    ntn_id: &str,
    orbit_type: &str,
    altitude_km: u32,
    min_elevation_deg: u32,
    pass_angle_deg: f64,
    in_eclipse: bool,
    battery_soc_pct: u32,
    step_tag: &str,
) -> Result<LeoPassTelemetry, NetconfError> {
    subscriber.set_orbital_pass_state(
        ntn_id,
        OrbitalPassState {
            pass_angle_deg,
            in_eclipse,
            battery_soc_pct,
        },
    );

    if in_eclipse && battery_soc_pct <= ECLIPSE_AUTONOMY_SOC_THRESHOLD_PCT {
        let mut shed_edit = ObjectEdit::new(ManagedFunctionKind::NTNFunction, ntn_id);
        shed_edit.administrative_state = Some("LOCKED".to_string());
        engine
            .apply_southbound_sync(
                &[shed_edit],
                "sat-obc",
                WriterOrigin::SatObcAutonomy,
                WriteMeta {
                    tx_id: Some(format!("obc-eclipse-{step_tag}")),
                    traceparent: None,
                    writer_origin: WriterOrigin::SatObcAutonomy,
                    ..Default::default()
                },
            )
            .await?;
    }

    let cfg_xml = engine.get_config_xml("running").await?;
    let is_unlocked = cfg_xml.contains(&format!("<id>{ntn_id}</id>"))
        && cfg_xml[cfg_xml.find(&format!("<id>{ntn_id}</id>")).unwrap_or(0)..]
            .split("</NTNFunction>")
            .next()
            .unwrap_or("")
            .contains("<administrativeState>UNLOCKED</administrativeState>");

    let telem = LeoPassTelemetry::compute(
        orbit_type,
        altitude_km,
        min_elevation_deg,
        pass_angle_deg,
        in_eclipse,
        battery_soc_pct,
    );
    let active = is_unlocked && telem.feeder_link_aos;
    let mut op = OperationalStateEntry::default_from_admin(
        ManagedFunctionKind::NTNFunction,
        ntn_id,
        if active { "UNLOCKED" } else { "LOCKED" },
    );
    op.operational_state = if active {
        "ENABLED".to_string()
    } else {
        "DISABLED".to_string()
    };
    op.availability_status = if active {
        "IN_SERVICE".to_string()
    } else {
        "OFF_LINE".to_string()
    };
    op.ntn = Some(telem.to_operational());
    engine.upsert_operational_state(op).await;

    Ok(telem)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keplerian_leo_pass_computes_zenith_horizon_and_ka_doppler() {
        // Overhead zenith at 550 km LEO: slant range == 550 km, elevation == 90 deg, Doppler == 0 Hz, RTT == 4 ms
        let zenith = LeoPassTelemetry::compute("LEO", 550, 10, 0.0, false, 95);
        assert!((zenith.elevation_deg - 90.0).abs() < 1e-6);
        assert_eq!(zenith.slant_range_km, 550);
        assert_eq!(zenith.rtt_ms, 4);
        assert_eq!(zenith.doppler_shift_hz, 0);
        assert!(zenith.feeder_link_aos);

        // Approaching LEO pass (theta = -12 deg, el ~ 15.5 deg): positive Ka-band Doppler (> +350 kHz), longer slant range
        let approaching = LeoPassTelemetry::compute("LEO", 550, 10, -12.0, false, 95);
        assert!(approaching.slant_range_km > 1400);
        assert!(approaching.doppler_shift_hz > 350_000);
        assert!(approaching.feeder_link_aos);

        // Beyond horizon mask (theta = 25 deg at 550 km -> elevation < 0 deg -> LOS_BLACKOUT)
        let blackout = LeoPassTelemetry::compute("LEO", 550, 10, 25.0, true, 28);
        assert!(!blackout.feeder_link_aos);
        assert!(blackout.doppler_shift_hz < -300_000);
        assert_eq!(blackout.battery_soc_pct, 28);

        // GEO at 35,786 km zenith: ~239 ms two-way RTT, 0 Hz Doppler
        let geo = LeoPassTelemetry::compute("GEO", 35_786, 10, 0.0, false, 100);
        assert_eq!(geo.rtt_ms, 239);
        assert_eq!(geo.doppler_shift_hz, 0);
    }

    #[test]
    fn ofdm_isac_scales_range_resolution_and_conserves_comm_prbs() {
        // 400 MHz @ 28 GHz, 20% sensing PRBs (B_eff = 80 MHz) -> ~187 cm range resolution
        let s20 = IsacWaveformTelemetry::compute("MONOSTATIC", 400, 28, 20, 20.0);
        // Doubling sensing PRB budget to 40% (B_eff = 160 MHz) halves range resolution (~94 cm)
        let s40 = IsacWaveformTelemetry::compute("MONOSTATIC", 400, 28, 40, 20.0);

        assert_eq!(s20.range_resolution_cm, 187);
        assert_eq!(s40.range_resolution_cm, 94);
        assert_eq!(s20.velocity_resolution_cms, 27);
        assert!(s40.comm_dl_thp_mbps < s20.comm_dl_thp_mbps);
        assert!((s20.comm_dl_thp_mbps - 2704.0).abs() < 0.2);
        assert!((s40.comm_dl_thp_mbps - 2028.0).abs() < 0.2);
    }
}
