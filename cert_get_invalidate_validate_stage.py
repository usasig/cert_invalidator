import requests
import pandas as pd
import json
import urllib3
import getpass

# Suppress insecure request warnings (e.g., for self-signed certificates in lab environments)
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def login_vmanage(controller_ip, username, password):
    """
    Logs into vManage and retrieves JSESSIONID and X-XSRF-TOKEN.

    Args:
        controller_ip (str): The IP address or hostname of the vManage controller.
        username (str): The username for vManage login.
        password (str): The password for vManage login.

    Returns:
        tuple: A tuple containing (jsessionid, xsrf_token, requests_session) if successful,
               otherwise (None, None, None). The requests_session is returned
               to maintain cookies across subsequent API calls.
    """
    
    
    
    session = requests.Session()
    session.verify = False # Disable SSL verification for lab environments. IMPORTANT: Use proper CA verification in production.

    login_url = f"https://{controller_ip}/j_security_check"
    payload = {
        "j_username": username,
        "j_password": password
    }

    print(f"Attempting to log in to https://{controller_ip}...")
    try:
        login_response = session.post(login_url, data=payload, allow_redirects=False)

        print(f"Login POST response status code: {login_response.status_code}")

        if "<!DOCTYPE html>" in login_response.text or "<html" in login_response.text:
            print("Login POST returned HTML content, indicating failed authentication or redirection to login page.")
            print(f"Login response content (first 500 chars): {login_response.text[:500]}...")
            print("Please check your credentials and if MFA is required for this user.")
            return None, None, None

        if login_response.status_code in [302, 303]:
            location_header = login_response.headers.get('Location', '')
            print(f"Login failed. Received redirect status code: {login_response.status_code}. Location: {location_header}")
            if '/login.html' in location_header:
                print("Redirected to login page, indicating failed authentication.")
            print("Please check your credentials and if MFA is required for this user.")
            return None, None, None
        elif login_response.status_code != 200:
            print(f"Login failed with unexpected status code: {login_response.status_code}. Response: {response.text}")
            print("Please check your credentials and if MFA is required for this user.")
            return None, None, None
        
        print("Login POST successful. Extracting JSESSIONID...")
        jsessionid = session.cookies.get('JSESSIONID')
        if not jsessionid:
            print("JSESSIONID not found in login response cookies. Login might have failed or cookie name is different.")
            return None, None, None

        print(f"JSESSIONID obtained: {jsessionid}")

        xsrf_token = session.cookies.get('X-XSRF-TOKEN')
        if xsrf_token:
            print(f"X-XSRF-TOKEN found in cookies after login: {xsrf_token}")
            return jsessionid, xsrf_token, session
        else:
            print("X-XSRF-TOKEN not found in cookies after initial login. Trying token endpoint...")

        token_url = f"https://{controller_ip}/dataservice/client/token"
        print(f"Attempting to retrieve X-XSRF-TOKEN from {token_url}...")
        token_response = session.get(token_url)

        print(f"Token endpoint response status code: {token_response.status_code}")

        if token_response.status_code == 200:
            if "<!DOCTYPE html>" in token_response.text or "<html" in token_response.text:
                print("Token endpoint returned HTML content, indicating authentication issue.")
                print(f"Token response content (first 500 chars): {token_response.text[:500]}...")
                print("This likely means the login was not fully successful or MFA is required.")
                return None, None, None

            try:
                token_data = token_response.json()
                xsrf_token = token_data.get('token')
                if xsrf_token:
                    print(f"X-XSRF-TOKEN obtained from JSON response: {xsrf_token}")
                    return jsessionid, xsrf_token, session
                else:
                    print(f"JSON response from {token_url} did not contain 'token' key. Response: {token_data}")
            except json.JSONDecodeError:
                print("Response from token endpoint is not JSON. Assuming it's the token itself.")
                xsrf_token = token_response.text.strip()
                if xsrf_token:
                    print(f"X-XSRF-TOKEN obtained as plain text: {xsrf_token}")
                    return jsessionid, xsrf_token, session
                else:
                    print("Token endpoint returned empty or unparseable content.")
        else:
            print(f"Failed to retrieve X-XSRF-TOKEN from {token_url}. Status: {token_response.status_code}, Response: {token_response.text}")
        
        print("Could not obtain X-XSRF-TOKEN by any method.")
        return None, None, None

    except requests.exceptions.ConnectionError as conn_err:
        print(f"Connection error during login: {conn_err}. Check controller IP and network connectivity.")
        return None, None, None
    except requests.exceptions.RequestException as req_err:
        print(f"An error occurred during login: {req_err}")
        return None, None, None

def get_all_device_info(controller_ip, jsessionid, xsrf_token, session):
    """
    Retrieves ALL device information from the SD-WAN Catalyst Controller.
    This is used to get site-name mapping, as the API's site-id parameter expects a number.

    Args:
        controller_ip (str): The IP address or hostname of the SD-WAN Catalyst Controller.
        jsessionid (str): The JSESSIONID cookie.
        xsrf_token (str): The X-XSRF-TOKEN.
        session (requests.Session): The requests session object.

    Returns:
        pandas.DataFrame: A DataFrame containing device information, or None if the request fails.
    """
    url = f"https://{controller_ip}/dataservice/device"
    params = {} # No site-id filter here, we want all devices

    headers = {
        "Accept": "application/json",
        "X-XSRF-TOKEN": xsrf_token
    }

    cookies = {
        "JSESSIONID": jsessionid,
        "X-XSRF-TOKEN": xsrf_token
    }

    print(f"\nAttempting to retrieve ALL device info from {url}...")

    try:
        response = session.get(url, headers=headers, cookies=cookies, params=params)
        print(f"Device Info API Response Status Code: {response.status_code}")

        response.raise_for_status()

        raw_data = response.json()
        
        if isinstance(raw_data, dict) and 'data' in raw_data and isinstance(raw_data['data'], list):
            data = raw_data['data']
        else:
            print(f"Error: Expected a dictionary with a 'data' key containing a list from /device API. Got: {type(raw_data)}. Raw response: {raw_data}")
            return pd.DataFrame()

        clean_data = [item for item in data if isinstance(item, dict) and item]

        if clean_data:
            df = pd.DataFrame(clean_data)
            
            if 'device-type' in df.columns:
                df.rename(columns={'device-type': 'deviceType'}, inplace=True)
            else:
                print("Warning: 'device-type' column not found in device info response. This might cause issues.")

            # Ensure required columns exist and are string type
            if 'uuid' not in df.columns:
                print("Warning: 'uuid' column not found in device info response.")
                return pd.DataFrame()
            if 'site-id' not in df.columns:
                print("Warning: 'site-id' column not found in device info response.")
                return pd.DataFrame()
            if 'site-name' not in df.columns:
                print("Warning: 'site-name' column not found in device info response. Using 'site-id' as fallback.")
                df['site-name'] = df['site-id']
            if 'deviceType' not in df.columns:
                print("Warning: 'deviceType' column (or original 'device-type') not found in device info response.")
                return pd.DataFrame()
            if 'system-ip' not in df.columns: # Ensure system-ip is available for staging API
                print("Warning: 'system-ip' column not found in device info response. Staging API might fail.")
                df['system-ip'] = 'N/A' # Placeholder

            df['uuid'] = df['uuid'].astype(str)
            df['site-id'] = df['site-id'].astype(str)
            df['site-name'] = df['site-name'].astype(str)
            df['deviceType'] = df['deviceType'].astype(str)
            df['system-ip'] = df['system-ip'].astype(str)

            return df
        else:
            print("No valid device data found in the response JSON after cleaning (might be empty list or all invalid items).")
            return pd.DataFrame()

    except requests.exceptions.HTTPError as http_err:
        print(f"HTTP error occurred during device info retrieval: {http_err} - Full Response: {response.text}")
    except requests.exceptions.ConnectionError as conn_err:
        print(f"Connection error occurred during device info retrieval: {conn_err}")
    except requests.exceptions.Timeout as timeout_err:
        print(f"Timeout error occurred during device info retrieval: {timeout_err}")
    except json.JSONDecodeError as json_err:
        print(f"JSON Decode Error during device info retrieval: {json_err} - Response content was not valid JSON. Full Response: {response.text}")
    except requests.exceptions.RequestException as req_err:
        print(f"An unexpected request error occurred during device info retrieval: {req_err}")
    return None

# Removed get_certificate_status function

def get_vedge_certificate_details(controller_ip, jsessionid, xsrf_token, session):
    """
    Retrieves detailed certificate information for vEdge devices.

    Args:
        controller_ip (str): The IP address or hostname of the SD-WAN Catalyst Controller.
        jsessionid (str): The JSESSIONID cookie.
        xsrf_token (str): The X-XSRF-TOKEN.
        session (requests.Session): The requests session object.

    Returns:
        pandas.DataFrame: A DataFrame containing vEdge certificate details, or None if the request fails.
    """
    url = f"https://{controller_ip}/dataservice/certificate/vedge/list"
    
    headers = {
        "Accept": "application/json",
        "X-XSRF-TOKEN": xsrf_token
    }

    cookies = {
        "JSESSIONID": jsessionid,
        "X-XSRF-TOKEN": xsrf_token
    }

    print(f"\nAttempting to retrieve vEdge certificate details from {url}...")

    try:
        response = session.get(url, headers=headers, cookies=cookies)
        print(f"vEdge Certificate Details API Response Status Code: {response.status_code}")

        response.raise_for_status()

        raw_data = response.json()
        
        if isinstance(raw_data, dict) and 'data' in raw_data and isinstance(raw_data['data'], list):
            data = raw_data['data']
        else:
            print(f"Error: Expected a dictionary with a 'data' key containing a list from /certificate/vedge/list API. Got: {type(raw_data)}. Raw response: {raw_data}")
            return pd.DataFrame()

        clean_data = [item for item in data if isinstance(item, dict) and item]

        if clean_data:
            df = pd.DataFrame(clean_data)
            
            if 'uuid' not in df.columns:
                print("Warning: 'uuid' column not found in vEdge cert details response.")
                return pd.DataFrame()
            
            df_selected = df[['uuid', 'vedgeCertificateState', 'expirationDate', 'certInstallStatus', 'host-name', 'site-id', 'site-name']].copy()
            df_selected.rename(columns={
                'vedgeCertificateState': 'state',
                'expirationDate': 'expiration_date',
                'certInstallStatus': 'status_category',
                'host-name': 'host-name_vedge',
                'site-id': 'site-id_vedge',
                'site-name': 'site-name_vedge'
            }, inplace=True)

            df_selected['uuid'] = df_selected['uuid'].astype(str)
            df_selected['state'] = df_selected['state'].astype(str).replace(['nan', 'None'], 'N/A')
            df_selected['status_category'] = df_selected['status_category'].astype(str).replace(['nan', 'None'], 'N/A')
            df_selected['expiration_date'] = df_selected['expiration_date'].astype(str).replace(['nan', 'None', 'NA'], 'N/A')

            return df_selected
        else:
            print("No valid vEdge certificate data found in the response JSON after cleaning.")
            return pd.DataFrame()

    except requests.exceptions.HTTPError as http_err:
        print(f"HTTP error occurred during vEdge cert details retrieval: {http_err} - Full Response: {response.text}")
    except requests.exceptions.ConnectionError as conn_err:
        print(f"Connection error occurred during vEdge cert details retrieval: {conn_err}")
    except requests.exceptions.Timeout as timeout_err:
        print(f"Timeout error occurred during vEdge cert details retrieval: {timeout_err}")
    except json.JSONDecodeError as json_err:
        print(f"JSON Decode Error during vEdge cert details retrieval: {json_err} - Response content was not valid JSON. Full Response: {response.text}")
    except requests.exceptions.RequestException as req_err:
        print(f"An unexpected request error occurred during vEdge cert details retrieval: {req_err}")
    return None

def set_device_to_staging_mode(controller_ip, jsessionid, xsrf_token, session, chasis_number, device_ip):
    """
    Puts a device into staging mode (stops data traffic) using its chasisNumber and deviceIP.

    Args:
        controller_ip (str): The IP address or hostname of the SD-WAN Catalyst Controller.
        jsessionid (str): The JSESSIONID cookie.
        xsrf_token (str): The X-XSRF-TOKEN.
        session (requests.Session): The requests session object.
        chasis_number (str): The chasisNumber (UUID) of the device to stage.
        device_ip (str): The system-ip/deviceIP of the device to stage.

    Returns:
        str: The Task ID if successful, None otherwise.
    """
    url = f"https://{controller_ip}/dataservice/certificate/device/stage"
    
    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-XSRF-TOKEN": xsrf_token
    }

    cookies = {
        "JSESSIONID": jsessionid,
        "X-XSRF-TOKEN": xsrf_token
    }

    payload = {
        "chasisNumber": chasis_number,
        "deviceIP": device_ip
    }

    print(f"\nAttempting to put device {chasis_number} ({device_ip}) into staging mode...")

    try:
        response = session.post(url, headers=headers, cookies=cookies, json=payload)
        print(f"Staging API Response Status Code: {response.status_code}")

        response.raise_for_status() # Raise HTTPError for bad responses (4xx or 5xx)

        response_data = response.json()
        if 'id' in response_data:
            task_id = response_data['id']
            print(f"Successfully initiated staging for device {chasis_number}. Task ID: {task_id}")
            return task_id
        else:
            print(f"Staging API did not return a Task ID. Response: {response_data}")
            return None

    except requests.exceptions.HTTPError as http_err:
        error_message = f"HTTP error during staging device {chasis_number}: {http_err}"
        try:
            error_details = response.json()
            if 'error' in error_details and 'message' in error_details['error']:
                error_message += f" Details: {error_details['error']['message']}"
        except json.JSONDecodeError:
            error_message += f" Raw Response: {response.text}"
        print(error_message)
        return None
    except requests.exceptions.ConnectionError as conn_err:
        print(f"Connection error during staging device {chasis_number}: {conn_err}")
        return None
    except requests.exceptions.Timeout as timeout_err:
        print(f"Timeout error during staging device {chasis_number}: {timeout_err}")
        return None
    except requests.exceptions.RequestException as req_err:
        print(f"An unexpected request error during staging device {chasis_number}: {req_err}")
        return None

def push_certificate_changes_to_controllers(controller_ip, jsessionid, xsrf_token, session):
    """
    Pushes (synchronizes) certificate changes to the controllers.
    This API does NOT take a request body when action=push.

    Args:
        controller_ip (str): The IP address or hostname of the SD-WAN Catalyst Controller.
        jsessionid (str): The JSESSIONID cookie.
        xsrf_token (str): The X-XSRF-TOKEN.
        session (requests.Session): The requests session object.

    Returns:
        str: The Task ID if successful, None otherwise.
    """
    url = f"https://{controller_ip}/dataservice/certificate/vedge/list?action=push"
    
    headers = {
        "Accept": "application/json",
        "X-XSRF-TOKEN": xsrf_token
    }

    cookies = {
        "JSESSIONID": jsessionid,
        "X-XSRF-TOKEN": xsrf_token
    }

    print(f"\nAttempting to push certificate changes to controllers via {url}...")

    try:
        response = session.post(url, headers=headers, cookies=cookies)
        print(f"Push API Response Status Code: {response.status_code}")

        response.raise_for_status()

        response_data = response.json()
        if 'id' in response_data:
            task_id = response_data['id']
            print(f"Successfully initiated push to controllers. Task ID: {task_id}")
            return task_id
        else:
            print(f"Push API did not return a Task ID. Response: {response_data}")
            return None

    except requests.exceptions.HTTPError as http_err:
        error_message = f"HTTP error during push to controllers: {http_err}"
        try:
            error_details = response.json()
            if 'error' in error_details and 'message' in error_details['error']:
                error_message += f" Details: {error_details['error']['message']}"
        except json.JSONDecodeError:
            error_message += f" Raw Response: {response.text}"
        print(error_message)
        return None
    except requests.exceptions.ConnectionError as conn_err:
        print(f"Connection error during push to controllers: {conn_err}")
        return None
    except requests.exceptions.Timeout as timeout_err:
        print(f"Timeout error during push to controllers: {timeout_err}")
        return None
    except requests.exceptions.RequestException as req_err:
        print(f"An unexpected request error during push to controllers: {req_err}")
        return None


if __name__ == "__main__":
    # --- Configuration ---
    CONTROLLER_IP = "10.76.5.111"
    CONTROLLER_NAME = "sinan-lab"

    print(f"Connecting to vManage controller: {CONTROLLER_NAME} ({CONTROLLER_IP})")

    username = input("Enter vManage username: ")
    password = getpass.getpass("Enter vManage password: ")

    jsessionid, xsrf_token, session = login_vmanage(CONTROLLER_IP, username, password)

    if jsessionid and xsrf_token and session:
        print("\nSuccessfully logged in. Proceeding to retrieve device and certificate status.")
        
        all_device_info_df = get_all_device_info(CONTROLLER_IP, jsessionid, xsrf_token, session)

        if all_device_info_df is None or all_device_info_df.empty:
            print("Failed to retrieve any device information. Cannot proceed.")
            exit()

        # Removed call to get_certificate_status as per user request
        # controller_cert_df = get_certificate_status(CONTROLLER_IP, jsessionid, xsrf_token, session)
        
        vedge_cert_df = get_vedge_certificate_details(CONTROLLER_IP, jsessionid, xsrf_token, session)

        all_device_info_df['cert_state'] = 'N/A'
        all_device_info_df['cert_status_category'] = 'N/A'
        all_device_info_df['cert_expiration_date'] = 'N/A'

        if vedge_cert_df is not None and not vedge_cert_df.empty:
            for index, row in vedge_cert_df.iterrows():
                uuid = row['uuid']
                state = row['state']
                status_category = row['status_category']
                expiration_date = row['expiration_date']
                
                mask = all_device_info_df['uuid'] == uuid
                if mask.any():
                    all_device_info_df.loc[mask, 'cert_state'] = state
                    all_device_info_df.loc[mask, 'cert_status_category'] = status_category
                    all_device_info_df.loc[mask, 'cert_expiration_date'] = expiration_date

        available_site_names = all_device_info_df['site-name'].unique()
        print("\nAvailable Site Names:")
        for site_name in sorted(available_site_names):
            print(f"- {site_name}")

        target_site_id_suffix = input("\nEnter the LAST 5 DIGITS of the Site ID you want to filter by: ").strip()

        if not target_site_id_suffix:
            print("No Site ID suffix provided. Exiting.")
        else:
            # Filter only vEdge devices for the target site
            devices_in_target_site_df = all_device_info_df[
                (all_device_info_df['site-id'].str.endswith(target_site_id_suffix)) &
                (all_device_info_df['deviceType'] == 'vedge') # Explicitly filter for vEdge
            ].copy()

            if devices_in_target_site_df.empty:
                print(f"No vEdge devices found with Site ID ending in: '{target_site_id_suffix}'. Please check the suffix and try again.")
            else:
                matched_full_site_ids = devices_in_target_site_df['site-id'].unique()
                print(f"\nSuccessfully identified vEdge devices for Site IDs ending in '{target_site_id_suffix}'.")
                print(f"This includes full Site IDs: {', '.join(sorted(matched_full_site_ids))}")

                final_display_df = devices_in_target_site_df[[
                    'site-name', 'site-id', 'host-name', 'deviceType', 'uuid', 'system-ip',
                    'cert_state', 'cert_status_category', 'cert_expiration_date'
                ]].copy()
                
                final_display_df.rename(columns={
                    'cert_state': 'Certificate State',
                    'cert_status_category': 'Certificate Status Category',
                    'cert_expiration_date': 'Certificate Expiration Date'
                }, inplace=True)

                final_display_df.fillna('N/A', inplace=True)

                print(f"\nCertificate Status for vEdge devices with Site ID ending in: '{target_site_id_suffix}'")
                pd.set_option('display.max_columns', None)
                pd.set_option('display.width', 1000)
                print(final_display_df.to_string())
                pd.reset_option('display.max_columns')
                pd.reset_option('display.width')

                if not final_display_df.empty:
                    stage_confirm = input(f"\nWould you like to put these {len(final_display_df)} vEdge device(s) into staging mode (stops data traffic)? (yes/no): ").strip().lower()

                    if stage_confirm == 'yes':
                        print("\nInitiating staging mode for selected vEdge devices...")
                        for index, row in final_display_df.iterrows():
                            chasis_num = row['uuid']
                            dev_ip = row['system-ip']
                            host_name = row['host-name']

                            if dev_ip == 'N/A':
                                print(f"Skipping staging for {host_name} ({chasis_num}): system-ip not available.")
                                continue

                            task_id = set_device_to_staging_mode(CONTROLLER_IP, jsessionid, xsrf_token, session, chasis_num, dev_ip)
                            if task_id:
                                print(f"Staging request sent for {host_name} ({chasis_num}). Task ID: {task_id}")
                            else:
                                print(f"Failed to send staging request for {host_name} ({chasis_num}).")
                        print("\nStaging mode operations completed.")

                        push_confirm = input("\nWould you like to push these certificate changes to the controllers now? (yes/no): ").strip().lower()
                        if push_confirm == 'yes':
                            push_task_id = push_certificate_changes_to_controllers(CONTROLLER_IP, jsessionid, xsrf_token, session)
                            if push_task_id:
                                print(f"Push to controllers initiated. Task ID: {push_task_id}")
                            else:
                                print("Failed to initiate push to controllers.")
                        else:
                            print("Push to controllers cancelled.")

                    else:
                        print("\nStaging mode operation cancelled.")
                else:
                    print("No vEdge devices to put into staging mode.")

    else:
        print("\nLogin failed. Cannot proceed with data retrieval.")