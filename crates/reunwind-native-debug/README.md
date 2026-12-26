<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
<!-- Copyright (c) 2026 Tommi Rantala <tt.rantala@gmail.com> -->

# reunwind-native-debug

The native Linux libraries share the writable C long from the target ABI
baseline. Keeping its definition in one archive member allows C callers
to link local, generic and companion static archives together.
