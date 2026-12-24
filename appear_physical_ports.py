import json
import requests
import urllib3
import os
import sys
import logging
from datetime import datetime, timezone
import time
import pyodbc
import math

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger(__name__)

# Remove insecure request warnings
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# === SQL SERVER CONFIG (AppearTV user database; never master, never sa) ===
FORBIDDEN_SQL_DATABASES = frozenset({"master", "model", "msdb", "tempdb"})


def normalize_sql_server(server):
    """ODBC/SQL Server uses a comma before the port (host,port), not a colon."""
    if not server:
        return server
    server = server.strip()
    if server.count(":") == 1:
        host, port = server.rsplit(":", 1)
        if port.isdigit():
            rewritten = f"{host},{port}"
            logger.warning(f"SQL_SERVER used colon before port; rewriting to {rewritten}")
            return rewritten
    return server


SQL_SERVER = normalize_sql_server(os.environ.get('SQL_SERVER'))
SQL_DATABASE = (os.environ.get('SQL_DATABASE') or '').strip()
SQL_USERNAME = (os.environ.get('SQL_USERNAME') or '').strip()
SQL_PASSWORD = os.environ.get('SQL_PASSWORD')

if not SQL_SERVER or not SQL_DATABASE or not SQL_USERNAME or not SQL_PASSWORD:
    logger.error("SQL_SERVER, SQL_DATABASE, SQL_USERNAME, and SQL_PASSWORD environment variables are required")
    sys.exit(1)

if SQL_DATABASE.lower() in FORBIDDEN_SQL_DATABASES:
    logger.error(
        f"SQL_DATABASE={SQL_DATABASE!r} is a system database. Use AppearTV (a user database), not master."
    )
    sys.exit(1)

if SQL_USERNAME.lower() == "sa":
    logger.error("SQL_USERNAME must not be sa. Use appeartv_sql (db_owner of AppearTV only).")
    sys.exit(1)

POLL_INTERVAL = int(os.environ.get('POLL_INTERVAL', 300))


def truncate(value, max_length):
    """Safely truncate a value to max_length."""
    if value is None:
        return None
    return str(value)[:max_length]


def utc_now_datetime2():
    """Naive UTC datetime2(0) for AppearTV.dbo.appear_physical_ports.timestamp."""
    return datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)


def build_connection_string():
    return (
        "Driver={ODBC Driver 18 for SQL Server};"
        f"Server={SQL_SERVER};"
        f"Database={SQL_DATABASE};"
        f"UID={SQL_USERNAME};"
        f"PWD={SQL_PASSWORD};"
        "Encrypt=yes;"
        "TrustServerCertificate=yes;"
    )


def get_db_connection():
    """Create and return a SQL Server connection to AppearTV as appeartv_sql."""
    conn = pyodbc.connect(build_connection_string())
    cursor = conn.cursor()
    cursor.execute("SELECT DB_NAME(), SUSER_SNAME()")
    db_name, login_name = cursor.fetchone()
    if (db_name or "").lower() in FORBIDDEN_SQL_DATABASES or (login_name or "").lower() == "sa":
        conn.close()
        raise Exception(
            f"Refusing session in system database or as sa "
            f"(database={db_name!r}, login={login_name!r}). Connect to AppearTV as appeartv_sql."
        )
    return conn


def test_db_connection():
    """Test database connection on startup."""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT 1")
        conn.close()
        logger.info("Database connection successful")
        return True
    except Exception as e:
        logger.error(f"Database connection failed: {e}")
        return False


def auth_login(chassis_ip, username, password):
    """Authenticate with the Appear device and return access token."""
    auth_login_json = json.dumps({
        "jsonrpc": "2.0",
        "method": "mmi:1.0/authentication/BeginSession",
        "params": {
            "local": {
                "username": username,
                "password": password if password else ""
            }
        },
        "id": "login"
    })
    response = requests.get(chassis_ip, data=auth_login_json, verify=False, timeout=30)
    response.raise_for_status()
    return json.loads(response.text)["result"]["accessToken"]


def get_physical_ports(chassis_ip, bearer_token):
    """Get physical ports information."""
    get_output_file_content = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ipGateway:1.28/physicalports/GetPhysicalPorts",
        "params": {}
    })
    response = requests.get(chassis_ip, headers=bearer_token, data=get_output_file_content, verify=False, timeout=30)
    response.raise_for_status()
    return json.loads(response.text)


def get_vlan_information(chassis_ip, bearer_token):
    """Get VLAN/IP interface information."""
    get_output_file_content2 = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ipGateway:1.28/ipinterface/GetIpInterfaces",
        "params": {}
    })
    response = requests.get(chassis_ip, headers=bearer_token, data=get_output_file_content2, verify=False, timeout=30)
    response.raise_for_status()
    return json.loads(response.text)


def get_mac_address(chassis_ip, bearer_token):
    """Get MAC addresses."""
    get_output_file_content3 = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ipGateway:1.28/physicalports/GetMacAddresses",
        "params": {}
    })
    response = requests.get(chassis_ip, headers=bearer_token, data=get_output_file_content3, verify=False, timeout=30)
    response.raise_for_status()
    return json.loads(response.text)


def get_sfp_status(chassis_ip, bearer_token):
    """Get SFP status information."""
    get_output_file_content4 = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ipGateway:1.28/physicalports/GetSfpStatus",
        "params": {
            "physicalports": {}
        }
    })
    response = requests.get(chassis_ip, headers=bearer_token, data=get_output_file_content4, verify=False, timeout=30)
    response.raise_for_status()
    return json.loads(response.text)


def export_x20_data(device_name, x20_ip, slot_number_hex, slot_number_int, username, password):
    """Export physical port data from a single X20 device slot."""
    chassis_ip = f"https://{x20_ip}/board/{slot_number_hex}/api/jsonrpc"
    login_ip = f"https://{x20_ip}/mmi/api/jsonrpc"
    json_rows = []
    data_already_processed = []

    try:
        # Use device-specific credentials directly
        bearer_token = {'Authorization': 'Bearer ' + auth_login(login_ip, username, password)}
        
        output_data = get_physical_ports(chassis_ip, bearer_token)
        output_data_vlans = get_vlan_information(chassis_ip, bearer_token)
        output_data_mac = get_mac_address(chassis_ip, bearer_token)
        output_data_sfp = get_sfp_status(chassis_ip, bearer_token)
        
        # Pulling required values from returned json dataset
        for row in output_data['result']['data']:
            for row2 in output_data_vlans['result']['data']:
                if row2['value'].get("physicalPortId") == row.get("key"):
                    for row3 in output_data_mac['result']['data']:
                        if row3.get("key") == row2['value'].get("physicalPortId"):
                            # Check if SFP data exists for this port
                            sfp_data_found = False
                            for row4 in output_data_sfp['result']['data']:
                                if row4.get("key") == row3.get("key"):
                                    sfp_data_found = True
                                    try:
                                        interface_number = row['value'].get("name")
                                    except Exception:
                                        interface_number = row['value'].get("ifname", "N/A")
                                    
                                    interface_label = row['value'].get("label", "N/A")
                                    interface_port = row['value'].get("portMode", "N/A")
                                    interface_port_id = row.get("key", "N/A")
                                    vlan_port_id = row2['value'].get("physicalPortId", "N/A")
                                    vlan_label = row2['value'].get("label", "N/A")
                                    vlan_number = row2['value'].get("vlan", "N/A")
                                    vlan_ssm = row2['value']['ipv4'].get("ipAddress", "N/A")
                                    vlan_ssm_gateway = row2['value']['ipv4'].get("gateway", "N/A")
                                    vlan_id = row2.get("key", "N/A")
                                    mac_id = row3.get("key", "N/A")
                                    mac_address = row3.get("value", "N/A")
                                    sfp_id = row4.get("key", "N/A")
                                    
                                    try:
                                        sfp_transceiver_array = row4['value']['value'].get("transceiver", "N/A")
                                        sfp_transceiver = sfp_transceiver_array[0]
                                    except Exception:
                                        sfp_transceiver = "N/A"
                                    
                                    try:
                                        sfp_br_nominal = row4['value']['value'].get("brNominal", "N/A")
                                    except Exception:
                                        sfp_br_nominal = "N/A"
                                    
                                    try:
                                        sfp_vendor_name = row4['value']['value'].get("vendorName", "N/A")
                                    except Exception:
                                        sfp_vendor_name = "N/A"
                                    
                                    try:
                                        sfp_vendor_pn = row4['value']['value'].get("vendorPN", "N/A")
                                    except Exception:
                                        sfp_vendor_pn = "N/A"
                                    
                                    try:
                                        sfp_wavelength = row4['value']['value'].get("wavelength", "N/A")
                                    except Exception:
                                        sfp_wavelength = "N/A"
                                    
                                    try:
                                        sfp_vendor_sn = row4['value']['value'].get("vendorSN", "N/A")
                                    except Exception:
                                        sfp_vendor_sn = "N/A"
                                    
                                    try:
                                        sfp_temp = row4['value']['value']['diagnostics']['value'].get("temp", "N/A")
                                    except Exception:
                                        sfp_temp = "N/A"
                                    
                                    try:
                                        sfp_vcc = row4['value']['value']['diagnostics']['value'].get("vcc", "N/A")
                                    except Exception:
                                        sfp_vcc = "N/A"
                                    
                                    try:
                                        tx_mw = row4['value']['value']['diagnostics']['value'].get("txPwr")
                                        sfp_tx_power = f"{10 * math.log10(tx_mw):.2f} dBm" if isinstance(tx_mw, (int, float)) and tx_mw > 0 else "N/A"
                                    except Exception:
                                        sfp_tx_power = "N/A"
                                    
                                    try:
                                        rx_mw = row4['value']['value']['diagnostics']['value'].get("rxPwr")
                                        sfp_rx_power = f"{10 * math.log10(rx_mw):.2f} dBm" if isinstance(rx_mw, (int, float)) and rx_mw > 0 else "N/A"
                                    except Exception:
                                        sfp_rx_power = "N/A"
                                    
                                    uuid = device_name + "_" + str(slot_number_int) + "_" + interface_port + "_" + interface_port_id + "_" + vlan_id
                                    
                                    if uuid not in data_already_processed:
                                        data_already_processed.append(uuid)
                                        
                                        x20_json_data_raw = {
                                            "Chassis_IP": x20_ip,
                                            "Device_Name": device_name,
                                            "Card_Slot": slot_number_int,
                                            "Interface_Number": interface_number,
                                            "Interface_Label": interface_label,
                                            "Interface_Port": interface_port,
                                            "Interface_Port_ID": interface_port_id,
                                            "VLAN_Port_ID": vlan_port_id,
                                            "VLAN_Label": vlan_label,
                                            "VLAN_Number": vlan_number,
                                            "VLAN_SSM": vlan_ssm,
                                            "VLAN_SSM_Gateway": vlan_ssm_gateway,
                                            "VLAN_ID": vlan_id,
                                            "MAC_ID": mac_id,
                                            "MAC_Address": mac_address,
                                            "SFP_ID": sfp_id,
                                            "SFP_Transceiver": sfp_transceiver,
                                            "SFP_BR_Nominal": sfp_br_nominal,
                                            "SFP_Vendor_Name": sfp_vendor_name,
                                            "SFP_Vendor_PN": sfp_vendor_pn,
                                            "SFP_Wavelength": sfp_wavelength,
                                            "SFP_Vendor_SN": sfp_vendor_sn,
                                            "SFP_Temp": sfp_temp,
                                            "SFP_VCC": sfp_vcc,
                                            "SFP_TX_Power": sfp_tx_power,
                                            "SFP_RX_Power": sfp_rx_power,
                                            "UUID": uuid,
                                            "Timestamp": utc_now_datetime2(),
                                            "Device_Slot_Checkmk": f"{device_name} Slot {slot_number_int} {interface_number}"
                                        }
                                        json_rows.append(x20_json_data_raw)
                            
                            # If no SFP data found, create entry without SFP info
                            if not sfp_data_found:
                                try:
                                    interface_number = row['value'].get("name")
                                except Exception:
                                    interface_number = row['value'].get("ifname", "N/A")
                                
                                interface_label = row['value'].get("label", "N/A")
                                interface_port = row['value'].get("portMode", "N/A")
                                interface_port_id = row.get("key", "N/A")
                                vlan_port_id = row2['value'].get("physicalPortId", "N/A")
                                vlan_label = row2['value'].get("label", "N/A")
                                vlan_number = row2['value'].get("vlan", "N/A")
                                vlan_ssm = row2['value']['ipv4'].get("ipAddress", "N/A")
                                vlan_ssm_gateway = row2['value']['ipv4'].get("gateway", "N/A")
                                vlan_id = row2.get("key", "N/A")
                                mac_id = row3.get("key", "N/A")
                                mac_address = row3.get("value", "N/A")
                                
                                uuid = device_name + "_" + str(slot_number_int) + "_" + interface_port + "_" + interface_port_id + "_" + vlan_id
                                
                                if uuid not in data_already_processed:
                                    data_already_processed.append(uuid)
                                    
                                    x20_json_data_raw = {
                                        "Chassis_IP": x20_ip,
                                        "Device_Name": device_name,
                                        "Card_Slot": slot_number_int,
                                        "Interface_Number": interface_number,
                                        "Interface_Label": interface_label,
                                        "Interface_Port": interface_port,
                                        "Interface_Port_ID": interface_port_id,
                                        "VLAN_Port_ID": vlan_port_id,
                                        "VLAN_Label": vlan_label,
                                        "VLAN_Number": vlan_number,
                                        "VLAN_SSM": vlan_ssm,
                                        "VLAN_SSM_Gateway": vlan_ssm_gateway,
                                        "VLAN_ID": vlan_id,
                                        "MAC_ID": mac_id,
                                        "MAC_Address": mac_address,
                                        "SFP_ID": "N/A",
                                        "SFP_Transceiver": "N/A",
                                        "SFP_BR_Nominal": "N/A",
                                        "SFP_Vendor_Name": "N/A",
                                        "SFP_Vendor_PN": "N/A",
                                        "SFP_Wavelength": "N/A",
                                        "SFP_Vendor_SN": "N/A",
                                        "SFP_Temp": "N/A",
                                        "SFP_VCC": "N/A",
                                        "SFP_TX_Power": "N/A",
                                        "SFP_RX_Power": "N/A",
                                        "UUID": uuid,
                                        "Timestamp": utc_now_datetime2(),
                                        "Device_Slot_Checkmk": f"{device_name} Slot {slot_number_int} {interface_number}"
                                    }
                                    json_rows.append(x20_json_data_raw)
        
        logger.info(f"Successfully gathered {len(json_rows)} physical port records from {device_name} slot {slot_number_int}")
        return json_rows
        
    except requests.exceptions.RequestException as e:
        logger.error(f"Network error connecting to {device_name} ({x20_ip}) slot {slot_number_int}: {e}")
        return []
    except Exception as e:
        logger.warning(f"Not a network card or error processing {device_name} slot {slot_number_int}: {e}")
        return []


def bulk_upsert_physical_ports(cursor, rows):
    """Bulk upsert physical ports data using staging table."""
    if not rows:
        return
    
    # Deduplicate rows by UUID, keeping the last occurrence
    seen = {}
    for row in rows:
        seen[row[0]] = row
    unique_rows = list(seen.values())
    
    logger.info(f"Bulk upserting {len(unique_rows)} physical port rows via staging table (deduplicated from {len(rows)})")
    start_time = time.time()
    
    # Create staging table
    cursor.execute("""
        IF OBJECT_ID('tempdb..#staging_physical_ports') IS NOT NULL
            DROP TABLE #staging_physical_ports;
        
        CREATE TABLE #staging_physical_ports (
            uuid NVARCHAR(100),
            chassis_ip NVARCHAR(15),
            device_name NVARCHAR(255),
            card_slot NVARCHAR(50),
            interface_number NVARCHAR(20),
            interface_label NVARCHAR(100),
            interface_port NVARCHAR(50),
            interface_port_id NVARCHAR(100),
            vlan_port_id NVARCHAR(100),
            vlan_label NVARCHAR(100),
            vlan_number NVARCHAR(10),
            vlan_ssm NVARCHAR(15),
            vlan_ssm_gateway NVARCHAR(15),
            vlan_id NVARCHAR(36),
            mac_id NVARCHAR(100),
            mac_address NVARCHAR(17),
            sfp_id NVARCHAR(100),
            sfp_transceiver NVARCHAR(100),
            sfp_br_nominal NVARCHAR(50),
            sfp_vendor_name NVARCHAR(100),
            sfp_vendor_pn NVARCHAR(100),
            sfp_wavelength NVARCHAR(20),
            sfp_vendor_sn NVARCHAR(100),
            sfp_temp NVARCHAR(20),
            sfp_vcc NVARCHAR(20),
            sfp_tx_power NVARCHAR(20),
            sfp_rx_power NVARCHAR(20),
            timestamp datetime2(0),
            device_slot_checkmk NVARCHAR(100)
        );
    """)
    
    # Insert into staging
    cursor.executemany("""
        INSERT INTO #staging_physical_ports (
            uuid, chassis_ip, device_name, card_slot, interface_number, interface_label,
            interface_port, interface_port_id, vlan_port_id, vlan_label, vlan_number,
            vlan_ssm, vlan_ssm_gateway, vlan_id, mac_id, mac_address, sfp_id,
            sfp_transceiver, sfp_br_nominal, sfp_vendor_name, sfp_vendor_pn,
            sfp_wavelength, sfp_vendor_sn, sfp_temp, sfp_vcc, sfp_tx_power,
            sfp_rx_power, timestamp, device_slot_checkmk
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, unique_rows)
    
    logger.info(f"Staging table populated in {time.time() - start_time:.2f} seconds")
    
    merge_start = time.time()
    
    # Merge (upsert) from staging to main table
    cursor.execute("""
        MERGE dbo.appear_physical_ports WITH (HOLDLOCK) AS target
        USING #staging_physical_ports AS source
        ON target.uuid = source.uuid
        WHEN MATCHED THEN
            UPDATE SET
                chassis_ip = source.chassis_ip,
                device_name = source.device_name,
                card_slot = source.card_slot,
                interface_number = source.interface_number,
                interface_label = source.interface_label,
                interface_port = source.interface_port,
                interface_port_id = source.interface_port_id,
                vlan_port_id = source.vlan_port_id,
                vlan_label = source.vlan_label,
                vlan_number = source.vlan_number,
                vlan_ssm = source.vlan_ssm,
                vlan_ssm_gateway = source.vlan_ssm_gateway,
                vlan_id = source.vlan_id,
                mac_id = source.mac_id,
                mac_address = source.mac_address,
                sfp_id = source.sfp_id,
                sfp_transceiver = source.sfp_transceiver,
                sfp_br_nominal = source.sfp_br_nominal,
                sfp_vendor_name = source.sfp_vendor_name,
                sfp_vendor_pn = source.sfp_vendor_pn,
                sfp_wavelength = source.sfp_wavelength,
                sfp_vendor_sn = source.sfp_vendor_sn,
                sfp_temp = source.sfp_temp,
                sfp_vcc = source.sfp_vcc,
                sfp_tx_power = source.sfp_tx_power,
                sfp_rx_power = source.sfp_rx_power,
                timestamp = source.timestamp,
                device_slot_checkmk = source.device_slot_checkmk
        WHEN NOT MATCHED THEN
            INSERT (uuid, chassis_ip, device_name, card_slot, interface_number, interface_label,
                    interface_port, interface_port_id, vlan_port_id, vlan_label, vlan_number,
                    vlan_ssm, vlan_ssm_gateway, vlan_id, mac_id, mac_address, sfp_id,
                    sfp_transceiver, sfp_br_nominal, sfp_vendor_name, sfp_vendor_pn,
                    sfp_wavelength, sfp_vendor_sn, sfp_temp, sfp_vcc, sfp_tx_power,
                    sfp_rx_power, timestamp, device_slot_checkmk)
            VALUES (source.uuid, source.chassis_ip, source.device_name, source.card_slot,
                    source.interface_number, source.interface_label, source.interface_port,
                    source.interface_port_id, source.vlan_port_id, source.vlan_label,
                    source.vlan_number, source.vlan_ssm, source.vlan_ssm_gateway,
                    source.vlan_id, source.mac_id, source.mac_address, source.sfp_id,
                    source.sfp_transceiver, source.sfp_br_nominal, source.sfp_vendor_name,
                    source.sfp_vendor_pn, source.sfp_wavelength, source.sfp_vendor_sn,
                    source.sfp_temp, source.sfp_vcc, source.sfp_tx_power, source.sfp_rx_power,
                    source.timestamp, source.device_slot_checkmk);
    """)
    
    rows_affected = cursor.rowcount
    
    cursor.execute("DROP TABLE #staging_physical_ports")
    
    logger.info(f"Merge completed in {time.time() - merge_start:.2f} seconds")
    logger.info(f"Upserted {rows_affected} physical port records")
    logger.info(f"Total bulk upsert time: {time.time() - start_time:.2f} seconds")


def run_physical_ports_collection():
    """Run physical ports collection cycle across all devices."""
    logger.info("Starting physical ports collection cycle")
    
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Fetch chassis list with device-specific credentials and card slots
        cursor.execute("""
            SELECT chassis_name, chassis_ip, chassis_username, chassis_password, card_slots
            FROM dbo.appear_chassis_list
        """)
        chassis_list = cursor.fetchall()
        
        if not chassis_list:
            logger.warning("No chassis found in dbo.appear_chassis_list. Add devices to monitor.")
            conn.close()
            return False
        
        all_rows = []
        
        for chassis_name, chassis_ip, chassis_username, chassis_password, card_slots_json in chassis_list:
            # Handle NULL values from database
            username = chassis_username if chassis_username else ""
            password = chassis_password if chassis_password else ""
            card_slots_json = card_slots_json if card_slots_json else '[]'
            
            logger.info(f"Interrogating {chassis_name}")
            
            try:
                slot_list = json.loads(card_slots_json)
            except json.JSONDecodeError:
                logger.warning(f"Invalid JSON in card_slots for {chassis_name}: {card_slots_json}")
                continue
            
            for slot in slot_list:
                try:
                    slot_num = int(slot)
                    send_this_slot = hex(slot_num)[2:]
                    logger.info(f"Gathering physical port information from {chassis_name} slot {slot}")
                    rows = export_x20_data(chassis_name, chassis_ip, send_this_slot, slot_num, username, password)
                    
                    # Convert to tuple format for database insertion
                    for row in rows:
                        db_row = (
                            truncate(row['UUID'], 100),
                            truncate(row['Chassis_IP'], 15),
                            truncate(row['Device_Name'], 255),
                            truncate(str(row['Card_Slot']), 50),
                            truncate(row['Interface_Number'], 20),
                            truncate(row['Interface_Label'], 100),
                            truncate(row['Interface_Port'], 50),
                            truncate(row['Interface_Port_ID'], 100),
                            truncate(row['VLAN_Port_ID'], 100),
                            truncate(row['VLAN_Label'], 100),
                            truncate(str(row['VLAN_Number']), 10),
                            truncate(row['VLAN_SSM'], 15),
                            truncate(row['VLAN_SSM_Gateway'], 15),
                            truncate(row['VLAN_ID'], 36),
                            truncate(row['MAC_ID'], 100),
                            truncate(row['MAC_Address'], 17),
                            truncate(row['SFP_ID'], 100),
                            truncate(row['SFP_Transceiver'], 100),
                            truncate(str(row['SFP_BR_Nominal']), 50),
                            truncate(row['SFP_Vendor_Name'], 100),
                            truncate(row['SFP_Vendor_PN'], 100),
                            truncate(str(row['SFP_Wavelength']), 20),
                            truncate(row['SFP_Vendor_SN'], 100),
                            truncate(str(row['SFP_Temp']), 20),
                            truncate(str(row['SFP_VCC']), 20),
                            truncate(row['SFP_TX_Power'], 20),
                            truncate(row['SFP_RX_Power'], 20),
                            row['Timestamp'],
                            truncate(row['Device_Slot_Checkmk'], 100)
                        )
                        all_rows.append(db_row)
                    
                except ValueError:
                    logger.warning(f"Non-integer slot value {slot} on {chassis_name}, skipping")
        
        # Sort rows based on device name and card slot
        all_rows = sorted(all_rows, key=lambda x: (x[2] or '', x[3] or ''))
        
        bulk_upsert_physical_ports(cursor, all_rows)
        
        conn.commit()
        logger.info(f"Physical ports collection complete. Processed {len(all_rows)} total physical port records")
        conn.close()
        return True
        
    except pyodbc.Error as e:
        logger.error(f"Database error: {e}")
        return False
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        return False


def main():
    """Main entry point with infinite loop."""
    logger.info("=" * 50)
    logger.info("Appear Physical Ports Collector Starting")
    logger.info("=" * 50)
    
    logger.info(f"SQL Server: {SQL_SERVER}/{SQL_DATABASE} (login {SQL_USERNAME})")
    logger.info(f"Poll interval: {POLL_INTERVAL} seconds")
    logger.info("Using device-specific credentials from dbo.appear_chassis_list")
    
    if not test_db_connection():
        logger.error("Failed to connect to database. Exiting.")
        sys.exit(1)
    
    while True:
        try:
            run_physical_ports_collection()
                
        except Exception as e:
            logger.error(f"Unexpected error in collection cycle: {e}")
        
        logger.info(f"Sleeping for {POLL_INTERVAL} seconds until next cycle...")
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()