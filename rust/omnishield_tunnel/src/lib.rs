mod dpi;
mod tun_device;
mod tunnel;

use crate::dpi::TunnelConfig;
use crate::tunnel::TunnelCallbacks;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, jlongArray, jstring, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use std::os::unix::io::RawFd;
use std::sync::Arc;

struct JniCallbacks {
    vm: JavaVM,
    callback_obj: GlobalRef,
}

impl TunnelCallbacks for JniCallbacks {
    fn protect_socket(&self, fd: RawFd) -> bool {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return false;
        };
        let res = env.call_method(
            self.callback_obj.as_obj(),
            "protectSocket",
            "(I)Z",
            &[JValue::Int(fd as jint)],
        );
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return false;
        }
        res.ok().and_then(|v| v.z().ok()).unwrap_or(false)
    }

    fn resolve_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let j_query = env.byte_array_from_slice(query).ok()?;
        let res = env.call_method(
            self.callback_obj.as_obj(),
            "resolveDns",
            "([B)[B",
            &[JValue::Object(&j_query)],
        );
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
            return None;
        }
        let obj = res.ok()?.l().ok()?;
        if obj.is_null() {
            return None;
        }
        let j_resp = JByteArray::from(obj);
        env.convert_byte_array(j_resp).ok()
    }

    fn on_log(
        &self,
        severity: i32,
        protocol: &str,
        target: &str,
        action: &str,
        latency_ms: i64,
        detail: &str,
    ) {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            return;
        };
        let (Ok(j_proto), Ok(j_target), Ok(j_action), Ok(j_detail)) = (
            env.new_string(protocol),
            env.new_string(target),
            env.new_string(action),
            env.new_string(detail),
        ) else {
            return;
        };
        let _ = env.call_method(
            self.callback_obj.as_obj(),
            "onLog",
            "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;JLjava/lang/String;)V",
            &[
                JValue::Int(severity),
                JValue::Object(&j_proto),
                JValue::Object(&j_target),
                JValue::Object(&j_action),
                JValue::Long(latency_ms),
                JValue::Object(&j_detail),
            ],
        );
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }
}

fn read_jstring(env: &mut JNIEnv, value: &JString) -> String {
    if value.is_null() {
        return String::new();
    }
    env.get_string(value)
        .map(|s| s.into())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    mtu: jint,
    bypass_mode: jint,
    tcp_chunk_size: jint,
    chunk_delay_ms: jint,
    http_header_bypass: jboolean,
    block_quic: jboolean,
    domain_rule_mode: jint,
    domain_rules_raw: JString,
    enable_logs: jboolean,
    callback: JObject,
) -> jboolean {
    if tun_fd < 0 || callback.is_null() {
        return JNI_FALSE;
    }
    let rules_str = read_jstring(&mut env, &domain_rules_raw);
    let config = TunnelConfig::from_raw(
        bypass_mode,
        tcp_chunk_size,
        chunk_delay_ms,
        http_header_bypass != 0,
        block_quic != 0,
        domain_rule_mode,
        &rules_str,
        enable_logs != 0,
    );
    let Ok(vm) = env.get_java_vm() else {
        return JNI_FALSE;
    };
    let Ok(global_cb) = env.new_global_ref(callback) else {
        return JNI_FALSE;
    };
    let callbacks = Arc::new(JniCallbacks {
        vm,
        callback_obj: global_cb,
    });
    let safe_mtu = mtu.clamp(1280, 9000) as u16;
    match tunnel::start_tunnel(tun_fd as RawFd, safe_mtu, config, callbacks) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeUpdateConfig(
    mut env: JNIEnv,
    _class: JClass,
    bypass_mode: jint,
    tcp_chunk_size: jint,
    chunk_delay_ms: jint,
    http_header_bypass: jboolean,
    block_quic: jboolean,
    domain_rule_mode: jint,
    domain_rules_raw: JString,
    enable_logs: jboolean,
) {
    let rules_str = read_jstring(&mut env, &domain_rules_raw);
    let config = TunnelConfig::from_raw(
        bypass_mode,
        tcp_chunk_size,
        chunk_delay_ms,
        http_header_bypass != 0,
        block_quic != 0,
        domain_rule_mode,
        &rules_str,
        enable_logs != 0,
    );
    tunnel::update_config(config);
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) {
    tunnel::stop_tunnel();
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeGetStats(
    env: JNIEnv,
    _class: JClass,
) -> jlongArray {
    let values = tunnel::get_stats();
    let Ok(arr) = env.new_long_array(values.len() as i32) else {
        return std::ptr::null_mut();
    };
    if env.set_long_array_region(&arr, 0, &values).is_err() {
        return std::ptr::null_mut();
    }
    arr.into_raw()
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeResetCounters(
    _env: JNIEnv,
    _class: JClass,
) {
    tunnel::reset_counters();
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string("omnishield-ipstack/0.2.0-direct")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
