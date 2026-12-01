//! Kotlin `io.github.ljw097.mosaic.MosaicNative`에서 부르는 JNI 함수들. 문자열만 주고받는다.

use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;

use crate::session;

fn read(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(Into::into).unwrap_or_default()
}

fn ret(env: &mut JNIEnv, s: &str) -> jstring {
    env.new_string(s).map(|j| j.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// 연결을 시작한다. 성공하면 빈 문자열, 아니면 오류 문구.
#[no_mangle]
pub extern "system" fn Java_io_github_ljw097_mosaic_MosaicNative_start(
    mut env: JNIEnv,
    _class: JClass,
    profile: JString,
    lang: JString,
    mode: JString,
) -> jstring {
    let (p, l, m) = (read(&mut env, &profile), read(&mut env, &lang), read(&mut env, &mode));
    let r = session::start(&p, &l, &m).err().unwrap_or_default();
    ret(&mut env, &r)
}

#[no_mangle]
pub extern "system" fn Java_io_github_ljw097_mosaic_MosaicNative_stop(_env: JNIEnv, _class: JClass) {
    session::stop();
}

/// 상태 JSON 문자열
#[no_mangle]
pub extern "system" fn Java_io_github_ljw097_mosaic_MosaicNative_status(mut env: JNIEnv, _class: JClass) -> jstring {
    let s = session::status().to_string();
    ret(&mut env, &s)
}
