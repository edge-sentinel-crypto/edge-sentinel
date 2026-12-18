# Third-Party Notices

Edge Sentinel bundles or depends on the following third-party open-source
components. Each remains under its own license held by its respective copyright
holders. This file is provided for attribution and compliance; it does not
relicense Edge Sentinel itself (see LICENSE).

## Apache License 2.0

The following components are licensed under the Apache License, Version 2.0
(https://www.apache.org/licenses/LICENSE-2.0):

- AndroidX / Jetpack libraries - © The Android Open Source Project
  - androidx.core:core-ktx
  - androidx.activity:activity-compose
  - androidx.compose (BOM: ui, ui-graphics, ui-tooling, material3,
    material-icons-extended, ui-test-*)
  - androidx.lifecycle:lifecycle-runtime-compose, -viewmodel-compose, -service
  - androidx.navigation:navigation-compose
  - androidx.hilt:hilt-navigation-compose, hilt-work, hilt-compiler
  - androidx.room:room-runtime, -ktx, -compiler, -testing
  - androidx.sqlite:sqlite, sqlite-framework, sqlite-ktx
  - androidx.work:work-runtime-ktx
  - androidx.datastore:datastore-preferences
  - androidx.core:core-splashscreen
  - androidx.glance:glance-appwidget, glance-material3
  - androidx.test.ext:junit, androidx.test.espresso:espresso-core
- Dagger Hilt (com.google.dagger:hilt-android, hilt-android-compiler)
  - © Google LLC
- Kotlin standard library and Kotlin Gradle/Compose tooling
  - © JetBrains s.r.o. and contributors (Apache-2.0)

## Eclipse Public License 1.0

- JUnit 4 (junit:junit) - © the JUnit contributors (EPL-1.0)

## Apache License 2.0 (mapping)

- osmdroid (org.osmdroid:osmdroid-android) - © osmdroid contributors (Apache-2.0)

## Bundled offline tower data

Cell tower data from [OpenCelliD](https://opencellid.org/), licensed under
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/).
See the [attribution guidance](https://docs.opencellid.org/docs/attribution).
The app's proprietary software license does not replace the data license.
Credit OpenCelliD, link the source and license, indicate changes and share
adapted data under the same license as required by CC BY-SA 4.0.

The APK includes the following country extracts, not just links. The app labels
this snapshot 2026-10-17. The files are country-filtered, condensed to nine
CSV fields and gzip-compressed. SHA-256 identifies the shipped compressed bytes:

- US (MCC 310-316), `assets/us_towers.csv.gz`:
  `7212f1ab16e82b19881e7f0660370c4ea3a93862107f1c33d5e6c9503ad7993d`
- Canada (MCC 302), `assets/ca_towers.csv.gz`:
  `e9cc42efdc9acb8bfd7ffeb41b88ec509a14d0d931e8ac1253a68fa2e321a294`

## Network resources (not bundled)

- OpenStreetMap map data - [OpenStreetMap contributors](https://www.openstreetmap.org/copyright),
  ODbL 1.0. Map views request tiles subject to the tile provider's usage policy.
- Additional country packs are optional OpenCelliD downloads from the GitHub
  Releases mirror or the OpenCelliD API, separate from the two included files.

## SQLCipher for Android

[SQLCipher for Android 4.22.0](https://github.com/sqlcipher/sqlcipher-android/tree/v4.22.0)
(`net.zetetic:sqlcipher-android`) includes the native [SQLCipher database
engine](https://github.com/sqlcipher/sqlcipher/tree/v4.22.0). The Android binding
and database engine are distributed under the following BSD-style terms.

```text
Copyright (c) 2008-2023, ZETETIC LLC
Copyright (c) 2025, ZETETIC LLC
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
    * Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
    * Redistributions in binary form must reproduce the above copyright
      notice, this list of conditions and the following disclaimer in the
      documentation and/or other materials provided with the distribution.
    * Neither the name of the ZETETIC LLC nor the
      names of its contributors may be used to endorse or promote products
      derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY ZETETIC LLC ''AS IS'' AND ANY
EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL ZETETIC LLC BE LIABLE FOR ANY
DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
(INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
