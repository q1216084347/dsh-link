// 构建签名后的 Android release APK：先同步 PWA 资源，再调用 Gradle assembleRelease。
// 所有缓存 / 临时目录固定在项目 .cache 下，杜绝写入 C 盘。

import { cpSync, mkdirSync, copyFileSync, existsSync, statSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const cache = join(root, '.cache');
const tmp = join(cache, 'tmp');
const gradleHome = join(cache, 'gradle');
const assetsDir = join(here, 'app', 'src', 'main', 'assets', 'app');

for (const dir of [cache, tmp, gradleHome, assetsDir]) mkdirSync(dir, { recursive: true });

cpSync(join(root, 'mobile'), assetsDir, { recursive: true, force: true });
console.log(`[dsh-link] mobile assets -> ${assetsDir}`);

const env = {
  ...process.env,
  GRADLE_USER_HOME: gradleHome,
  ANDROID_HOME: process.env.ANDROID_HOME || 'D:/android-sdk',
  ANDROID_SDK_ROOT: process.env.ANDROID_SDK_ROOT || 'D:/android-sdk',
  TMPDIR: tmp,
  TEMP: tmp,
  TMP: tmp,
  GRADLE_OPTS: `-Dorg.gradle.daemon=false -Djava.io.tmpdir=${tmp.replace(/\\/g, '/')}`,
};

const gradlew = join(here, 'gradlew');
const result = spawnSync('bash', [gradlew, 'assembleRelease', '--no-daemon'], {
  cwd: here,
  env,
  stdio: 'inherit',
  shell: process.platform === 'win32',
});
if (result.status !== 0) {
  console.error(`[dsh-link] Gradle failed with ${result.status}`);
  process.exit(result.status || 1);
}

const apk = join(here, 'app', 'build', 'outputs', 'apk', 'release', 'app-release.apk');
if (!existsSync(apk)) {
  console.error('[dsh-link] signed release APK not found after build');
  process.exit(1);
}
const dist = join(root, 'dist');
mkdirSync(dist, { recursive: true });
const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
const target = join(dist, `dsh-link-v${version}-release.apk`);
copyFileSync(apk, target);
console.log(`[dsh-link] release APK -> ${target} (${(statSync(target).size / 1024 / 1024).toFixed(1)} MB)`);
