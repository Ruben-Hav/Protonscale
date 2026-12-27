// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause
package com.tailscale.ipn.ui.view

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.tailscale.ipn.R
import com.tailscale.ipn.ui.components.Header
import com.tailscale.ipn.ui.util.AndroidTVUtil.isAndroidTV
import com.tailscale.ipn.ui.viewModel.ProtonEntry
import com.tailscale.ipn.ui.viewModel.ProtonViewModel

/**
 * Lists the ways to reach a country: directly, or first through a Secure Core server in another
 * country. Tapping a row connects to the fastest server on that route; the play mark sets it to
 * auto-connect when the VPN starts; the trailing arrow drills into its individual servers.
 */
@Composable
fun ProtonEntryPickerView(
    countryCode: String,
    onBack: () -> Unit,
    onConnect: () -> Unit,
    onNavigateToServers: (String) -> Unit,
    model: ProtonViewModel = viewModel()
) {
  val entries by model.entries.collectAsState()
  val autoConnect by model.autoConnect.collectAsState()
  val busy by model.busy.collectAsState()

  LaunchedEffect(countryCode) { model.loadEntries(countryCode) }

  // Direct first, then alphabetical by display name.
  val ordered =
      remember(entries) {
        entries.sortedWith(
            compareBy<ProtonEntry> { it.entry.isNotEmpty() }
                .thenBy { countryDisplayName(it.entry) })
      }

  Scaffold(
      topBar = {
        Header(
            title = { Text(countryDisplayName(countryCode)) },
            onBack = onBack,
            isTv = isAndroidTV())
      }) { innerPadding ->
        if (ordered.isEmpty()) {
          Box(Modifier.padding(innerPadding).padding(24.dp).fillMaxWidth()) {
            Text(
                stringResource(
                    if (busy) R.string.proton_loading_servers else R.string.proton_no_servers))
          }
        } else {
          LazyColumn(modifier = Modifier.padding(innerPadding)) {
            items(ordered, key = { it.entry }) { route ->
              val secureCore = route.entry.isNotEmpty()
              val isAuto = autoConnect == countryCode to route.entry
              ListItem(
                  modifier =
                      Modifier.clickable {
                        model.connectCountry(countryCode, route.entry)
                        onConnect()
                      },
                  leadingContent = {
                    AutoConnectButton(isAuto) { model.toggleAutoConnect(countryCode, route.entry) }
                  },
                  headlineContent = {
                    Text(
                        if (secureCore)
                            stringResource(
                                R.string.proton_entry_via, countryDisplayName(route.entry))
                        else stringResource(R.string.proton_entry_direct))
                  },
                  supportingContent = {
                    val count = stringResource(R.string.proton_server_count, route.count)
                    Text(
                        listOfNotNull(
                                stringResource(R.string.proton_secure_core).takeIf { secureCore },
                                count,
                                stringResource(R.string.proton_autoconnect_badge).takeIf { isAuto })
                            .joinToString(" · "))
                  },
                  trailingContent = {
                    IconButton(onClick = { onNavigateToServers(route.entry) }) {
                      Icon(
                          Icons.AutoMirrored.Filled.KeyboardArrowRight,
                          contentDescription = stringResource(R.string.proton_view_servers))
                    }
                  })
              HorizontalDivider()
            }
            item {
              Text(
                  stringResource(R.string.proton_secure_core_hint),
                  modifier = Modifier.padding(16.dp),
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
          }
        }
      }
}

/** For example "Netherlands", or "Netherlands via Iceland" for a Secure Core route. */
@Composable
internal fun protonRouteName(countryCode: String, entryCode: String): String {
  val country = countryDisplayName(countryCode)
  if (entryCode.isEmpty()) return country
  return stringResource(R.string.proton_route_via, country, countryDisplayName(entryCode))
}
