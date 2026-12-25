mod socks5;
mod tun_device;
mod tunnel;

use crate::tunnel::TunnelCallbacks;
use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JValue};
use jni::sys::{jboolean, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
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
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeStart(
    env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    socks_port: jint,
    block_quic: jboolean,
    mtu: jint,
    callback: JObject,
) -> jboolean {
    if tun_fd < 0 || socks_port <= 0 || socks_port > 65535 || callback.is_null() {
        return JNI_FALSE;
    }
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
    match tunnel::start_tunnel(
        tun_fd as RawFd,
        socks_port as u16,
        block_quic != 0,
        safe_mtu,
        callbacks,
    ) {
        Ok(()) => JNI_TRUE,
        Err(_) => JNI_FALSE,
    }
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) {
    tunnel::stop_tunnel();
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeQuicBlockedCount(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    tunnel::quic_blocked_count()
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeResetCounters(
    _env: JNIEnv,
    _class: JClass,
) {
    tunnel::reset_quic_blocked_count();
}

#[no_mangle]
pub extern "system" fn Java_com_omnishield_app_tunnel_NativeTunnel_nativeVersion(
    env: JNIEnv,
    _class: JClass,
) -> jstring {
    env.new_string("omnishield-ipstack/0.1.0")
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
