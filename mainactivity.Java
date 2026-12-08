
Kotlin
package com.example.network.model

enum class DeviceCategory(val label: String) {
  ROUTER("Router / Gateway"),
  PHONE_TABLET("Phone / Tablet"),
  COMPUTER("Computer"),
  MEDIA_TV("Media / TV"),
  SMART_SPEAKER("Smart Speaker"),
  PRINTER("Printer / Scanner"),
  IOT_SMART_HOME("Smart Home / IoT"),
  NAS_SERVER("NAS / Server"),
  CAMERA("Camera / Security"),
  UNKNOWN("Network Device"),
}

data class LocalNetworkInfo(
  val isConnected: Boolean = false,
  val transportLabel: String = "Disconnected",
  val interfaceName: String = "",
  val localIp: String = "",
  val prefixLength: Int = 24,
  val subnetMask: String = "",
  val cidrNotation: String = "",
  val gatewayIp: String? = null,
  val dnsServers: List<String> = emptyList(),
  val broadcastIp: String? = null,
  val ipv6Addresses: List<String> = emptyList(),
  val localMac: String? = null,
  val scannableHosts: List<String> = emptyList(),
)

data class OpenPortInfo(
  val port: Int,
  val serviceName: String,
  val banner: String? = null,
)

data class MdnsServiceInfo(
  val serviceType: String,
  val serviceName: String,
  val port: Int,
  val attributes: Map<String, String> = emptyMap(),
)

data class UpnpDeviceInfo(
  val friendlyName: String? = null,
  val manufacturer: String? = null,
  val modelName: String? = null,
  val deviceType: String? = null,
  val serverHeader: String? = null,
  val locationUrl: String? = null,
)

data class DiscoveredDevice(
  val ipAddress: String,
  val macAddress: String? = null,
  val vendor: String? = null,
  val hostname: String? = null,
  val customAlias: String? = null,
  val friendlyName: String? = null,
  val category: DeviceCategory = DeviceCategory.UNKNOWN,
  val latencyMs: Long? = null,
  val isGateway: Boolean = false,
  val isThisDevice: Boolean = false,
  val isOnline: Boolean = true,
  val openPorts: List<OpenPortInfo> = emptyList(),
  val mdnsServices: List<MdnsServiceInfo> = emptyList(),
  val upnpInfo: UpnpDeviceInfo? = null,
  val httpTitle: String? = null,
  val identificationSignals: List<String> = emptyList(),
  val firstSeenMillis: Long = System.currentTimeMillis(),
  val lastSeenMillis: Long = System.currentTimeMillis(),
) {
  val displayName: String
    get() =
      customAlias?.takeIf { it.isNotBlank() }
        ?: friendlyName?.takeIf { it.isNotBlank() }
        ?: upnpInfo?.friendlyName?.takeIf { it.isNotBlank() }
        ?: mdnsServices.firstOrNull { it.serviceName.isNotBlank() }?.serviceName
        ?: hostname?.takeIf { it.isNotBlank() && it != ipAddress }
        ?: httpTitle?.takeIf { it.isNotBlank() }
        ?: vendor?.takeIf { !it.startsWith("Private") }?.let { "$it Device" }
        ?: if (isGateway) "Network Gateway" else if (isThisDevice) "This Android Device" else ipAddress
}

data class ScanProgress(
  val isScanning: Boolean = false,
  val phaseLabel: String = "",
  val scannedCount: Int = 0,
  val totalCount: Int = 0,
  val lastScanTimeMillis: Long? = null,
) {
  val fraction: Float
    get() = if (totalCount <= 0) 0f else (scannedCount.toFloat() / totalCount.toFloat()).coerceIn(0f, 1f)
}

data class PingSample(
  val sequence: Int,
  val reachable: Boolean,
  val rttMs: Long?,
  val method: String,
)
2. LAN Discovery Engine (app/src/main/java/com/example/network/LanDiscoveryEngine.kt)
Kotlin
package com.example.network

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import com.example.network.model.DiscoveredDevice
import com.example.network.model.LocalNetworkInfo
import com.example.network.model.MdnsServiceInfo
import com.example.network.model.OpenPortInfo
import com.example.network.model.PingSample
import com.example.network.model.ScanProgress
import com.example.network.model.UpnpDeviceInfo
import java.io.File
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume

sealed interface ScanEvent {
  data class Progress(
    val progress: ScanProgress,
    val devices: List<DiscoveredDevice>,
  ) : ScanEvent

  data class Completed(
    val progress: ScanProgress,
    val devices: List<DiscoveredDevice>,
  ) : ScanEvent
}

class LanDiscoveryEngine(private val context: Context) {

  private val quickProbePorts =
    listOf(
      80 to "HTTP",
      443 to "HTTPS",
      22 to "SSH",
      445 to "SMB",
      554 to "RTSP",
      631 to "IPP",
      1883 to "MQTT",
      3389 to "RDP",
      5000 to "UPnP/DSM",
      5900 to "VNC",
      8008 to "Cast",
      8009 to "Cast-TLS",
      8060 to "Roku",
      8080 to "HTTP-Alt",
      9100 to "JetDirect",
      32400 to "Plex",
      62078 to "Apple-Sync",
    )

  private val deepProbePorts =
    listOf(
      21 to "FTP",
      22 to "SSH",
      23 to "Telnet",
      53 to "DNS",
      80 to "HTTP",
      110 to "POP3",
      135 to "MS-RPC",
      139 to "NetBIOS",
      143 to "IMAP",
      443 to "HTTPS",
      445 to "SMB",
      515 to "LPD",
      548 to "AFP",
      554 to "RTSP",
      631 to "IPP",
      1883 to "MQTT",
      2049 to "NFS",
      3306 to "MySQL",
      3389 to "RDP",
      5000 to "UPnP/DSM",
      5001 to "Synology-SSL",
      5432 to "PostgreSQL",
      5900 to "VNC",
      6379 to "Redis",
      8008 to "Cast",
      8009 to "Cast-TLS",
      8060 to "Roku",
      8080 to "HTTP-Alt",
      8443 to "HTTPS-Alt",
      9100 to "JetDirect",
      32400 to "Plex",
      62078 to "Apple-Sync",
    )

  private val mdnsServiceTypes =
    listOf(
      "_http._tcp.",
      "_googlecast._tcp.",
      "_airplay._tcp.",
      "_raop._tcp.",
      "_hap._tcp.",
      "_ipp._tcp.",
      "_printer._tcp.",
      "_smb._tcp.",
      "_ssh._tcp.",
      "_sonos._tcp.",
      "_spotify-connect._tcp.",
      "_companion-link._tcp.",
      "_workstation._tcp.",
      "_matter._tcp.",
    )

  fun inspectLocalNetwork(): LocalNetworkInfo {
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    val activeNetwork = cm?.activeNetwork
    val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
    val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }

    val isLanTransport =
      caps != null &&
        (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
          caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))

    val transportLabel =
      when {
        caps == null -> "Disconnected"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi LAN"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet LAN"
        caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular (No LAN)"
        else -> "Local Network"
      }

    if (linkProps != null) {
      val ipv4Link =
        linkProps.linkAddresses.firstOrNull {
          it.address is Inet4Address && !it.address.isLoopbackAddress
        }
      val localIp = ipv4Link?.address?.hostAddress
      if (!localIp.isNullOrBlank() && (isLanTransport || !caps!!.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))) {
        val prefix = ipv4Link.prefixLength
        val gateway =
          linkProps.routes
            .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway
            ?.hostAddress
            ?: linkProps.routes
              .firstOrNull { it.gateway is Inet4Address && !it.gateway!!.isAnyLocalAddress }
              ?.gateway
              ?.hostAddress
        val dnsList = linkProps.dnsServers.mapNotNull { it.hostAddress }
        val ipv6List =
          linkProps.linkAddresses
            .mapNotNull { it.address as? Inet6Address }
            .filter { !it.isLoopbackAddress }
            .mapNotNull { it.hostAddress?.substringBefore('%') }
        val ifName = linkProps.interfaceName ?: "wlan0"
        val localMac = readInterfaceMac(ifName)
        val scannable = SubnetCalculator.enumerateScannableHosts(localIp, prefix, gateway)
        return LocalNetworkInfo(
          isConnected = true,
          transportLabel = transportLabel,
          interfaceName = ifName,
          localIp = localIp,
          prefixLength = prefix,
          subnetMask = SubnetCalculator.computeSubnetMask(prefix),
          cidrNotation = SubnetCalculator.computeNetworkCidr(localIp, prefix),
          gatewayIp = gateway,
          dnsServers = dnsList,
          broadcastIp = SubnetCalculator.computeBroadcastIp(localIp, prefix),
          ipv6Addresses = ipv6List,
          localMac = localMac,
          scannableHosts = scannable,
        )
      }
    }

    val fallbackIf = findFallbackLanInterface()
    if (fallbackIf != null) {
      val (ifName, addr, prefix) = fallbackIf
      val localIp = addr.hostAddress ?: ""
      if (localIp.isNotBlank()) {
        val scannable = SubnetCalculator.enumerateScannableHosts(localIp, prefix, null)
        return LocalNetworkInfo(
          isConnected = true,
          transportLabel = if (ifName.startsWith("eth")) "Ethernet LAN" else "Wi-Fi LAN",
          interfaceName = ifName,
          localIp = localIp,
          prefixLength = prefix,
          subnetMask = SubnetCalculator.computeSubnetMask(prefix),
          cidrNotation = SubnetCalculator.computeNetworkCidr(localIp, prefix),
          gatewayIp = null,
          dnsServers = emptyList(),
          broadcastIp = SubnetCalculator.computeBroadcastIp(localIp, prefix),
          ipv6Addresses = emptyList(),
          localMac = readInterfaceMac(ifName),
          scannableHosts = scannable,
        )
      }
    }

    return LocalNetworkInfo(isConnected = false, transportLabel = transportLabel)
  }

  fun scanNetwork(networkInfo: LocalNetworkInfo): Flow<ScanEvent> =
    channelFlow {
      if (!networkInfo.isConnected || networkInfo.scannableHosts.isEmpty()) {
        send(
          ScanEvent.Completed(
            ScanProgress(isScanning = false, phaseLabel = "No active LAN", scannedCount = 0, totalCount = 0),
            emptyList(),
          )
        )
        return@channelFlow
      }

      val hosts = networkInfo.scannableHosts
      val total = hosts.size
      val now = System.currentTimeMillis()

      val mdnsByIp = ConcurrentHashMap<String, MutableList<MdnsServiceInfo>>()
      val upnpByIp = ConcurrentHashMap<String, UpnpDeviceInfo>()
      val hostBuilders = ConcurrentHashMap<String, HostAccumulator>()

      hostBuilders[networkInfo.localIp] =
        HostAccumulator(
          ip = networkInfo.localIp,
          mac = networkInfo.localMac,
          latencyMs = 0L,
          isThisDevice = true,
          isGateway = networkInfo.localIp == networkInfo.gatewayIp,
          firstSeenMillis = now,
        )

      val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
      val multicastLock =
        try {
          wifiManager?.createMulticastLock("LanLensDiscovery")?.apply {
            setReferenceCounted(false)
            acquire()
          }
        } catch (_: Exception) {
          null
        }

      try {
        send(
          ScanEvent.Progress(
            ScanProgress(isScanning = true, phaseLabel = "Discovering mDNS & UPnP services…", scannedCount = 0, totalCount = total),
            buildSnapshot(hostBuilders, mdnsByIp, upnpByIp, now),
          )
        )

        coroutineScope {
          val mdnsJob = launch {
            discoverMdnsServices(durationMs = 3500L) { ip, service ->
              mdnsByIp.getOrPut(ip) { mutableListOf() }.let { list ->
                synchronized(list) {
                  if (list.none { it.serviceType == service.serviceType && it.serviceName == service.serviceName }) {
                    list.add(service)
                  }
                }
              }
              hostBuilders.putIfAbsent(
                ip,
                HostAccumulator(
                  ip = ip,
                  isGateway = ip == networkInfo.gatewayIp,
                  isThisDevice = ip == networkInfo.localIp,
                  firstSeenMillis = now,
                ),
              )
            }
          }

          val ssdpJob = launch {
            discoverSsdpDevices(durationMs = 2400L) { ip, upnp ->
              upnpByIp[ip] = upnp
              hostBuilders.putIfAbsent(
                ip,
                HostAccumulator(
                  ip = ip,
                  isGateway = ip == networkInfo.gatewayIp,
                  isThisDevice = ip == networkInfo.localIp,
                  firstSeenMillis = now,
                ),
              )
            }
          }

          val completedCounter = AtomicInteger(0)
          val semaphore = Semaphore(40)
          val sweepJobs =
            hosts.map { ip ->
              async {
                semaphore.withPermit {
                  val probe = probeHostPresence(ip, isLocal = ip == networkInfo.localIp)
                  if (probe != null) {
                    val acc =
                      hostBuilders.getOrPut(ip) {
                        HostAccumulator(
                          ip = ip,
                          isGateway = ip == networkInfo.gatewayIp,
                          isThisDevice = ip == networkInfo.localIp,
                          firstSeenMillis = now,
                        )
                      }
                    acc.latencyMs = probe.latencyMs
                    if (probe.openPorts.isNotEmpty()) {
                      acc.openPorts.addAll(probe.openPorts)
                    }
                  }
                  val done = completedCounter.incrementAndGet()
                  if (done % 16 == 0 || done == total) {
                    send(
                      ScanEvent.Progress(
                        ScanProgress(
                          isScanning = true,
                          phaseLabel = "Sweeping subnet ($done/$total)…",
                          scannedCount = done,
                          totalCount = total,
                        ),
                        buildSnapshot(hostBuilders, mdnsByIp, upnpByIp, now),
                      )
                    )
                  }
                }
              }
            }

          sweepJobs.awaitAll()
          mdnsJob.join()
          ssdpJob.join()

          send(
            ScanEvent.Progress(
              ScanProgress(
                isScanning = true,
                phaseLabel = "Identifying vendors & hostnames…",
                scannedCount = total,
                totalCount = total,
              ),
              buildSnapshot(hostBuilders, mdnsByIp, upnpByIp, now),
            )
          )

          val arpMap = readArpTable()
          val enrichSemaphore = Semaphore(16)
          hostBuilders.values
            .map { acc ->
              async {
                enrichSemaphore.withPermit {
                  if (acc.mac.isNullOrBlank()) {
                    acc.mac = arpMap[acc.ip]
                  }
                  acc.vendor = OuiVendorDatabase.lookupVendor(acc.mac)
                  if (!acc.isThisDevice) {
                    acc.hostname = resolveHostname(acc.ip) ?: queryNetBiosName(acc.ip)
                    if (acc.openPorts.any { it.port == 80 || it.port == 8080 }) {
                      val port = if (acc.openPorts.any { it.port == 80 }) 80 else 8080
                      acc.httpTitle = fetchHttpTitle(acc.ip, port)
                    }
                  }
                }
              }
            }
            .awaitAll()
        }

        val finalDevices = buildSnapshot(hostBuilders, mdnsByIp, upnpByIp, System.currentTimeMillis())
        send(
          ScanEvent.Completed(
            ScanProgress(
              isScanning = false,
              phaseLabel = "Scan complete",
              scannedCount = total,
              totalCount = total,
              lastScanTimeMillis = System.currentTimeMillis(),
            ),
            finalDevices,
          )
        )
      } finally {
        try {
          if (multicastLock?.isHeld == true) {
            multicastLock.release()
          }
        } catch (_: Exception) {}
      }
    }.flowOn(Dispatchers.IO)

  suspend fun runDeepPortScan(ipAddress: String): List<OpenPortInfo> =
    withContext(Dispatchers.IO) {
      val semaphore = Semaphore(16)
      deepProbePorts
        .map { (port, name) ->
          async {
            semaphore.withPermit {
              if (isTcpPortOpen(ipAddress, port, timeoutMs = 350)) {
                val banner = if (port in listOf(21, 22, 23)) readTcpBanner(ipAddress, port) else null
                OpenPortInfo(port = port, serviceName = name, banner = banner)
              } else {
                null
              }
            }
          }
        }
        .awaitAll()
        .filterNotNull()
        .sortedBy { it.port }
    }

  suspend fun pingHost(ipAddress: String, count: Int = 5): List<PingSample> =
    withContext(Dispatchers.IO) {
      val samples = mutableListOf<PingSample>()
      for (seq in 1..count) {
        val start = System.nanoTime()
        var reachable = false
        var method = "ICMP"
        try {
          reachable = InetAddress.getByName(ipAddress).isReachable(900)
        } catch (_: Exception) {}

        if (!reachable) {
          val tcpAlive = probeTcpReachability(ipAddress, 80, 450) || probeTcpReachability(ipAddress, 443, 450)
          if (tcpAlive) {
            reachable = true
            method = "TCP"
          }
        }
        val elapsed = ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(1L)
        samples += PingSample(sequence = seq, reachable = reachable, rttMs = if (reachable) elapsed else null, method = method)
        if (seq < count) delay(250)
      }
      samples
    }
  // ... private helpers for TCP status checks, NsdManager resolution, SSDP M-SEARCH, UPnP XML parsing, NetBIOS NBSTAT, HTTP title, and /proc/net/arp
}
3. Fingerprinting & Subnet Helpers
app/src/main/java/com/example/network/DeviceFingerprinter.kt
Kotlin
package com.example.network

import android.os.Build
import com.example.network.model.DeviceCategory
import com.example.network.model.MdnsServiceInfo
import com.example.network.model.OpenPortInfo
import com.example.network.model.UpnpDeviceInfo

data class FingerprintResult(
  val category: DeviceCategory,
  val friendlyName: String?,
  val signals: List<String>,
)

object DeviceFingerprinter {

  fun classify(
    ipAddress: String,
    isGateway: Boolean,
    isThisDevice: Boolean,
    hostname: String?,
    vendor: String?,
    openPorts: List<OpenPortInfo>,
    mdnsServices: List<MdnsServiceInfo>,
    upnpInfo: UpnpDeviceInfo?,
    httpTitle: String?,
  ): FingerprintResult {
    val signals = mutableListOf<String>()
    val portSet = openPorts.map { it.port }.toSet()
    val mdnsTypes = mdnsServices.map { it.serviceType.lowercase() }
    val combinedText =
      listOfNotNull(
          hostname,
          vendor,
          upnpInfo?.friendlyName,
          upnpInfo?.manufacturer,
          upnpInfo?.modelName,
          upnpInfo?.deviceType,
          upnpInfo?.serverHeader,
          httpTitle,
          mdnsServices.joinToString(" ") { "${it.serviceName} ${it.attributes.values.joinToString(" ")}" },
        )
        .joinToString(" ")
        .lowercase()

    if (isGateway) signals += "Default network gateway"
    if (isThisDevice) signals += "Local Android host (${Build.MODEL})"
    if (mdnsServices.isNotEmpty()) {
      signals += "mDNS: ${mdnsServices.joinToString(", ") { it.serviceType.trimEnd('.') }.take(80)}"
    }
    if (upnpInfo != null) {
      val desc = listOfNotNull(upnpInfo.manufacturer, upnpInfo.modelName ?: upnpInfo.friendlyName).joinToString(" ")
      if (desc.isNotBlank()) signals += "UPnP: $desc"
    }
    if (openPorts.isNotEmpty()) {
      signals += "Open ports: ${openPorts.take(6).joinToString(", ") { it.port.toString() }}"
    }
    if (!httpTitle.isNullOrBlank()) signals += "HTTP title: $httpTitle"
    if (!vendor.isNullOrBlank() && !vendor.startsWith("Private")) signals += "Vendor OUI: $vendor"

    // Classification priority: Router -> This Device -> Printer -> Camera -> Speaker -> Media/TV -> NAS/Server -> IoT -> Phone -> Computer
    if (isGateway || containsAny(combinedText, "router", "gateway", "openwrt", "pfsense", "opnsense", "unifi", "ubiquiti", "eero", "mikrotik", "fritz", "asuswrt", "netgear", "tp-link", "linksys", "orbi") || (53 in portSet && (80 in portSet || 443 in portSet))) {
      val name = upnpInfo?.friendlyName ?: upnpInfo?.modelName ?: httpTitle?.takeIf { it.isNotBlank() } ?: vendor?.takeIf { !it.startsWith("Private") }?.let { "$it Router" } ?: if (isGateway) "Wi-Fi Router / Gateway" else null
      return FingerprintResult(DeviceCategory.ROUTER, name, signals.distinct())
    }
    if (isThisDevice) {
      val deviceName = listOfNotNull(Build.MANUFACTURER.replaceFirstChar { it.uppercase() }, Build.MODEL).distinct().joinToString(" ")
      return FingerprintResult(DeviceCategory.PHONE_TABLET, deviceName, signals.distinct())
    }
    if (mdnsTypes.any { it.contains("_ipp") || it.contains("_printer") || it.contains("_pdl-datastream") || it.contains("_scanner") } || 9100 in portSet || 631 in portSet || 515 in portSet || containsAny(combinedText, "printer", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "xerox", "lexmark")) {
      val name = mdnsServices.firstOrNull { it.serviceType.contains("ipp") || it.serviceType.contains("printer") }?.serviceName ?: upnpInfo?.friendlyName ?: httpTitle ?: vendor?.let { "$it Printer" }
      return FingerprintResult(DeviceCategory.PRINTER, name, signals.distinct())
    }
    if (554 in portSet || containsAny(combinedText, "camera", "ipcam", "rtsp", "hikvision", "reolink", "dahua", "wyze", "ring", "arlo", "eufy", "nest cam", "axis")) {
      return FingerprintResult(DeviceCategory.CAMERA, upnpInfo?.friendlyName ?: httpTitle ?: vendor?.let { "$it Camera" }, signals.distinct())
    }
    if (mdnsTypes.any { it.contains("_sonos") || it.contains("_spotify-connect") || it.contains("_raop") } || containsAny(combinedText, "sonos", "homepod", "echo", "alexa", "bose", "speaker", "soundbar", "heos", "yamaha")) {
      return FingerprintResult(DeviceCategory.SMART_SPEAKER, mdnsServices.firstOrNull()?.serviceName ?: upnpInfo?.friendlyName ?: vendor?.let { "$it Audio" }, signals.distinct())
    }
    if (mdnsTypes.any { it.contains("_googlecast") || it.contains("_airplay") || it.contains("_roku") } || 8008 in portSet || 8009 in portSet || 8060 in portSet || containsAny(combinedText, "chromecast", "google tv", "android tv", "apple tv", "roku", "bravia", "webos", "tizen", "shield", "firetv", "fire tv", "xbox", "playstation", "nintendo", "kodi")) {
      val castModel = mdnsServices.firstNotNullOfOrNull { it.attributes["fn"] ?: it.attributes["md"] }
      return FingerprintResult(DeviceCategory.MEDIA_TV, castModel ?: mdnsServices.firstOrNull()?.serviceName ?: upnpInfo?.friendlyName ?: vendor?.let { "$it Media Player" }, signals.distinct())
    }
    if (5000 in portSet || 5001 in portSet || 32400 in portSet || 2049 in portSet || mdnsTypes.any { it.contains("_afpovertcp") || it.contains("_nfs") } || containsAny(combinedText, "synology", "qnap", "truenas", "freenas", "unraid", "plex", "proxmox", "raspberrypi", "raspberry pi", "homeassistant", "home assistant", "ubuntu", "debian", "server", "nas")) {
      return FingerprintResult(DeviceCategory.NAS_SERVER, upnpInfo?.friendlyName ?: mdnsServices.firstOrNull()?.serviceName ?: hostname ?: httpTitle ?: vendor?.let { "$it Server" }, signals.distinct())
    }
    if (mdnsTypes.any { it.contains("_hap") || it.contains("_matter") || it.contains("_esphomelib") } || 1883 in portSet || containsAny(combinedText, "hue", "espressif", "esp32", "esp8266", "tuya", "shelly", "sonoff", "thermostat", "ecobee", "nest", "zigbee", "matter", "smart", "plug", "bulb", "switch", "sensor")) {
      return FingerprintResult(DeviceCategory.IOT_SMART_HOME, upnpInfo?.friendlyName ?: mdnsServices.firstOrNull()?.serviceName ?: httpTitle ?: hostname ?: vendor, signals.distinct())
    }
    if (62078 in portSet || mdnsTypes.any { it.contains("_companion-link") } || containsAny(combinedText, "iphone", "ipad", "pixel", "galaxy", "android", "oneplus", "xiaomi", "phone", "tablet")) {
      return FingerprintResult(DeviceCategory.PHONE_TABLET, mdnsServices.firstOrNull()?.serviceName ?: hostname ?: vendor?.let { "$it Mobile" }, signals.distinct())
    }
    if (mdnsTypes.any { it.contains("_workstation") || it.contains("_smb") || it.contains("_ssh") || it.contains("_rfb") } || 22 in portSet || 445 in portSet || 3389 in portSet || 5900 in portSet || containsAny(combinedText, "macbook", "imac", "mac-mini", "macmini", "desktop", "laptop", "pc", "workstation", "thinkpad", "dell", "lenovo", "windows", "vmware", "virtualbox", "qemu")) {
      return FingerprintResult(DeviceCategory.COMPUTER, mdnsServices.firstOrNull()?.serviceName ?: hostname ?: vendor?.let { "$it Computer" }, signals.distinct())
    }

    val fallbackName = upnpInfo?.friendlyName ?: mdnsServices.firstOrNull()?.serviceName ?: hostname ?: httpTitle
    return FingerprintResult(DeviceCategory.UNKNOWN, fallbackName, signals.distinct())
  }

  private fun containsAny(haystack: String, vararg needles: String): Boolean =
    needles.any { haystack.contains(it) }
}
app/src/main/java/com/example/network/SubnetCalculator.kt
Kotlin
package com.example.network

object SubnetCalculator {

  fun ipToInt(ip: String): Int? {
    val parts = ip.trim().split('.')
    if (parts.size != 4) return null
    var result = 0
    for (part in parts) {
      val octet = part.toIntOrNull() ?: return null
      if (octet !in 0..255) return null
      result = (result shl 8) or octet
    }
    return result
  }

  fun intToIp(value: Int): String =
    "${(value ushr 24) and 0xFF}.${(value ushr 16) and 0xFF}.${(value ushr 8) and 0xFF}.${value and 0xFF}"

  fun prefixToMaskInt(prefixLength: Int): Int {
    val clamped = prefixLength.coerceIn(0, 32)
    return if (clamped == 0) 0 else (-1 shl (32 - clamped))
  }

  fun computeSubnetMask(prefixLength: Int): String = intToIp(prefixToMaskInt(prefixLength))

  fun computeNetworkCidr(ip: String, prefixLength: Int): String {
    val ipInt = ipToInt(ip) ?: return "$ip/$prefixLength"
    val mask = prefixToMaskInt(prefixLength)
    return "${intToIp(ipInt and mask)}/$prefixLength"
  }

  fun computeBroadcastIp(ip: String, prefixLength: Int): String? {
    val ipInt = ipToInt(ip) ?: return null
    val mask = prefixToMaskInt(prefixLength)
    return intToIp((ipInt and mask) or mask.inv())
  }

  fun enumerateScannableHosts(
    localIp: String,
    prefixLength: Int,
    gatewayIp: String? = null,
    maxHosts: Int = 512,
  ): List<String> {
    val ipInt = ipToInt(localIp) ?: return emptyList()
    val effectivePrefix = if (prefixLength < 23) 24 else prefixLength.coerceIn(23, 30)
    val mask = prefixToMaskInt(effectivePrefix)
    val network = ipInt and mask
    val broadcast = network or mask.inv()

    val hosts = LinkedHashSet<String>()
    if (!gatewayIp.isNullOrBlank()) hosts.add(gatewayIp)

    var current = network + 1
    while (current < broadcast && hosts.size < maxHosts) {
      hosts.add(intToIp(current))
      current++
    }
    hosts.add(localIp)
    return hosts.toList()
  }
}
4. ViewModel & App Entry
app/src/main/java/com/example/ui/LanViewModel.kt
Kotlin
package com.example.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.LanDatabase
import com.example.data.LanRepository
import com.example.network.LanDiscoveryEngine
import com.example.network.ScanEvent
import com.example.network.model.DeviceCategory
import com.example.network.model.DiscoveredDevice
import com.example.network.model.LocalNetworkInfo
import com.example.network.model.OpenPortInfo
import com.example.network.model.PingSample
import com.example.network.model.ScanProgress
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class DeviceFilter(val label: String) {
  ALL("All"),
  IDENTIFIED("Identified"),
  ROUTERS("Routers"),
  COMPUTERS("Computers"),
  MEDIA_IOT("Media & IoT"),
  PRINTERS("Printers"),
  UNKNOWN("Unknown"),
}

data class DeviceInspectorState(
  val isDeepScanningPorts: Boolean = false,
  val deepScannedPorts: List<OpenPortInfo>? = null,
  val isPinging: Boolean = false,
  val pingSamples: List<PingSample> = emptyList(),
)

data class LanUiState(
  val networkInfo: LocalNetworkInfo = LocalNetworkInfo(),
  val scanProgress: ScanProgress = ScanProgress(),
  val liveDevices: List<DiscoveredDevice> = emptyList(),
  val cachedDevices: List<DiscoveredDevice> = emptyList(),
  val searchQuery: String = "",
  val selectedFilter: DeviceFilter = DeviceFilter.ALL,
  val hasCompletedAtLeastOneScan: Boolean = false,
  val inspectorStates: Map<String, DeviceInspectorState> = emptyMap(),
) {
  val filteredDevices: List<DiscoveredDevice>
    get() {
      val query = searchQuery.trim().lowercase()
      return liveDevices.filter { device ->
        val matchesFilter =
          when (selectedFilter) {
            DeviceFilter.ALL -> true
            DeviceFilter.IDENTIFIED -> device.category != DeviceCategory.UNKNOWN
            DeviceFilter.ROUTERS -> device.category == DeviceCategory.ROUTER
            DeviceFilter.COMPUTERS ->
              device.category == DeviceCategory.COMPUTER ||
                device.category == DeviceCategory.PHONE_TABLET ||
                device.category == DeviceCategory.NAS_SERVER
            DeviceFilter.MEDIA_IOT ->
              device.category == DeviceCategory.MEDIA_TV ||
                device.category == DeviceCategory.SMART_SPEAKER ||
                device.category == DeviceCategory.IOT_SMART_HOME ||
                device.category == DeviceCategory.CAMERA
            DeviceFilter.PRINTERS -> device.category == DeviceCategory.PRINTER
            DeviceFilter.UNKNOWN -> device.category == DeviceCategory.UNKNOWN
          }
        if (!matchesFilter) return@filter false
        if (query.isEmpty()) return@filter true
        listOfNotNull(
            device.ipAddress,
            device.displayName,
            device.vendor,
            device.hostname,
            device.macAddress,
            device.category.label,
            device.httpTitle,
            device.upnpInfo?.modelName,
            device.mdnsServices.joinToString(" ") { "${it.serviceName} ${it.serviceType}" },
          )
          .joinToString(" ")
          .lowercase()
          .contains(query)
      }
    }

  val totalServicesCount: Int
    get() = liveDevices.sumOf { it.openPorts.size + it.mdnsServices.size }

  val averageLatencyMs: Long?
    get() {
      val latencies = liveDevices.mapNotNull { it.latencyMs }.filter { it > 0 }
      return if (latencies.isEmpty()) null else latencies.average().toLong()
    }
}

class LanViewModel(application: Application) : AndroidViewModel(application) {

  private val repository: LanRepository =
    LanRepository(
      engine = LanDiscoveryEngine(application),
      deviceDao = LanDatabase.getInstance(application).deviceDao(),
    )

  private val _state = MutableStateFlow(LanUiState())
  val uiState: StateFlow<LanUiState> =
    combine(_state, repository.cachedDevicesFlow) { state, cached ->
      val aliases = cached.mapNotNull { d -> d.customAlias?.let { d.ipAddress to it } }.toMap()
      val mergedLive =
        state.liveDevices.map { d ->
          val alias = aliases[d.ipAddress]
          if (alias != null) d.copy(customAlias = alias) else d
        }
      state.copy(liveDevices = mergedLive, cachedDevices = cached)
    }.stateIn(
      scope = viewModelScope,
      started = SharingStarted.WhileSubscribed(5000),
      initialValue = LanUiState(),
    )

  private var scanJob: Job? = null

  init {
    refreshNetworkInfo(autoScanIfConnected = true)
  }

  fun refreshNetworkInfo(autoScanIfConnected: Boolean = false) {
    viewModelScope.launch {
      val info = withContext(Dispatchers.IO) { repository.inspectLocalNetwork() }
      _state.update { it.copy(networkInfo = info) }
      if (autoScanIfConnected && info.isConnected && !uiState.value.scanProgress.isScanning) {
        startScan()
      }
    }
  }

  fun startScan() {
    scanJob?.cancel()
    scanJob =
      viewModelScope.launch {
        val info = withContext(Dispatchers.IO) { repository.inspectLocalNetwork() }
        _state.update { it.copy(networkInfo = info) }
        if (!info.isConnected) {
          _state.update {
            it.copy(scanProgress = ScanProgress(isScanning = false, phaseLabel = "Not connected to LAN"))
          }
          return@launch
        }

        val aliases = repository.getAliasesMap()
        repository.scanNetwork(info).collect { event ->
          when (event) {
            is ScanEvent.Progress -> {
              val withAliases = event.devices.map { d -> aliases[d.ipAddress]?.let { d.copy(customAlias = it) } ?: d }
              _state.update { it.copy(scanProgress = event.progress, liveDevices = withAliases) }
            }
            is ScanEvent.Completed -> {
              val withAliases = event.devices.map { d -> aliases[d.ipAddress]?.let { d.copy(customAlias = it) } ?: d }
              _state.update {
                it.copy(
                  scanProgress = event.progress,
                  liveDevices = withAliases,
                  hasCompletedAtLeastOneScan = true,
                )
              }
              repository.persistScanResults(withAliases)
            }
          }
        }
      }
  }

  fun stopScan() {
    scanJob?.cancel()
    scanJob = null
    _state.update { it.copy(scanProgress = it.scanProgress.copy(isScanning = false, phaseLabel = "Scan stopped")) }
  }

  fun updateSearchQuery(query: String) = _state.update { it.copy(searchQuery = query) }
  fun selectFilter(filter: DeviceFilter) = _state.update { it.copy(selectedFilter = filter) }

  fun saveDeviceAlias(ipAddress: String, alias: String) {
    viewModelScope.launch {
      repository.saveCustomAlias(ipAddress, alias)
      _state.update { state ->
        state.copy(
          liveDevices = state.liveDevices.map { d ->
            if (d.ipAddress == ipAddress) d.copy(customAlias = alias.trim().takeIf { it.isNotBlank() }) else d
          }
        )
      }
    }
  }

  fun runDeepPortScan(ipAddress: String) {
    viewModelScope.launch {
      _state.update { state ->
        val current = state.inspectorStates[ipAddress] ?: DeviceInspectorState()
        state.copy(inspectorStates = state.inspectorStates + (ipAddress to current.copy(isDeepScanningPorts = true)))
      }
      val ports = repository.runDeepPortScan(ipAddress)
      _state.update { state ->
        val current = state.inspectorStates[ipAddress] ?: DeviceInspectorState()
        val updatedDevices =
          state.liveDevices.map { d ->
            if (d.ipAddress == ipAddress) {
              d.copy(openPorts = (d.openPorts + ports).distinctBy { it.port }.sortedBy { it.port })
            } else d
          }
        state.copy(
          liveDevices = updatedDevices,
          inspectorStates = state.inspectorStates + (ipAddress to current.copy(isDeepScanningPorts = false, deepScannedPorts = ports)),
        )
      }
    }
  }

  fun pingHost(ipAddress: String) {
    viewModelScope.launch {
      _state.update { state ->
        val current = state.inspectorStates[ipAddress] ?: DeviceInspectorState()
        state.copy(inspectorStates = state.inspectorStates + (ipAddress to current.copy(isPinging = true, pingSamples = emptyList())))
      }
      val samples = repository.pingHost(ipAddress, count = 5)
      _state.update { state ->
        val current = state.inspectorStates[ipAddress] ?: DeviceInspectorState()
        state.copy(inspectorStates = state.inspectorStates + (ipAddress to current.copy(isPinging = false, pingSamples = samples)))
      }
    }
  }

  fun clearCachedHistory() {
    viewModelScope.launch { repository.clearHistory() }
  }
}
app/src/main/java/com/example/MainActivity.kt
Kotlin
package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.example.ui.LanLensApp
import com.example.ui.theme.LanLensTheme

class MainActivity : ComponentActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    enableEdgeToEdge()
    setContent {
      LanLensTheme {
        LanLensApp()
      }
    }
  }
}
