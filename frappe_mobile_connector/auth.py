import frappe
import traceback
import requests
from frappe.core.doctype.user.user import generate_keys
from frappe.utils import now

@frappe.whitelist(allow_guest=True)
def mobile_login(usr, pwd):
    """
    Single API endpoint for mobile login.
    First authenticates user, then fetches user info using admin API credentials.
    """
    try:
        frappe.local.login_manager.authenticate(usr, pwd)
        
        logged_in_user = frappe.local.login_manager.user
        if logged_in_user.lower() != usr.lower():
            frappe.local.response["http_status_code"] = 401
            return {
                "success": False,
                "message": "Invalid credentials"
            }
        
        user_info = _get_user_info_with_admin_api(logged_in_user)
        
        if not user_info["success"]:
            frappe.local.response["http_status_code"] = 500
            return user_info
        
        return user_info
        
    except frappe.exceptions.AuthenticationError:
        frappe.local.response["http_status_code"] = 401
        return {
            "success": False,
            "message": "Invalid credentials"
        }
    except Exception as e:
        frappe.log_error(
            message=traceback.format_exc(),
            title="Mobile Login Error"
        )
        frappe.local.response["http_status_code"] = 500
        return {
            "success": False,
            "message": f"Server error: {str(e) or repr(e)}"
        }


def _get_user_info_with_admin_api(username):
    """
    Private helper method to fetch user information using admin API credentials.
    This method can ONLY be called internally from mobile_login().
    It's not exposed as a public API endpoint.
    """
    try:
        admin_api_key = frappe.conf.get('admin_api_key')
        admin_api_secret = frappe.conf.get('admin_api_secret')
        
        if not admin_api_key or not admin_api_secret:
            frappe.log_error(
                message="Admin API credentials not found in site config. Please set 'admin_api_key' and 'admin_api_secret'",
                title="Config Error - Mobile Login"
            )
            return {
                "success": False,
                "message": "System configuration error"
            }
        
        site_url = frappe.utils.get_url()
        
        api_url = f"{site_url}/api/method/frappe.desk.form.load.getdoc"
        
        headers = {
            'Authorization': f'token {admin_api_key}:{admin_api_secret}',
            'Content-Type': 'application/json'
        }
        
        params = {
            'doctype': 'User',
            'name': username
        }
        
        response = requests.get(api_url, headers=headers, params=params, timeout=30)
        
        if response.status_code != 200:
            frappe.log_error(
                message=f"API request failed with status {response.status_code}: {response.text}",
                title="API Request Error - Mobile Login"
            )
            return {
                "success": False,
                "message": "Failed to fetch user information"
            }
        
        api_data = response.json()
        
        if not api_data.get('docs') or len(api_data['docs']) == 0:
            return {
                "success": False,
                "message": "User not found in system"
            }
        
        user_data = api_data['docs'][0]
        
        api_key = user_data.get('api_key', '')
        api_secret = ''
        
        if not api_key:
            original_user = frappe.session.user if hasattr(frappe.session, 'user') else None
            try:
                frappe.set_user('Administrator')
                api_key, api_secret = generate_keys(username)
            finally:
                if original_user:
                    frappe.set_user(original_user)
                else:
                    frappe.set_user("Guest")
        else:
            original_user = frappe.session.user if hasattr(frappe.session, 'user') else None
            try:
                frappe.set_user('Administrator')
                user_doc = frappe.get_doc("User", username)
                api_secret = user_doc.get_password("api_secret", raise_exception=False) or ""
            finally:
                if original_user:
                    frappe.set_user(original_user)
                else:
                    frappe.set_user("Guest")
        
        roles = user_data.get('roles', [])
        
        role_profiles = []
        if user_data.get('role_profiles'):
            role_profiles = [rp.get('role_profile', '') for rp in user_data.get('role_profiles', [])]
        
        return {
            "success": True,
            "message": "Login successful",
            "name": user_data.get('name', ''),
            "email": user_data.get('email', ''),
            "full_name": user_data.get('full_name', ''),
            "api_key": api_key,
            "api_secret": api_secret,
            "username": user_data.get('name', ''),
            "firstName": user_data.get('first_name', ''),
            "lastName": user_data.get('last_name', ''),
            "timeZone": user_data.get('time_zone', ''),
            "userType": user_data.get('user_type', ''),
            "lastIp": user_data.get('last_ip', ''),
            "roles": roles,
            "roleProfiles": role_profiles,
            "lastLogin": now(),
            "owner": user_data.get('owner', ''),
            "creation": user_data.get('creation', ''),
            "modified": user_data.get('modified', ''),
            "modifiedBy": user_data.get('modified_by', ''),
            "docstatus": user_data.get('docstatus', 0)
        }
        
    except requests.exceptions.RequestException as e:
        frappe.log_error(
            message=f"HTTP request error for user {username}: {str(e)}\n{traceback.format_exc()}",
            title="HTTP Request Error - Mobile Login"
        )
        return {
            "success": False,
            "message": "Network error while fetching user information"
        }
    except Exception as e:
        frappe.log_error(
            message=f"Error in _get_user_info_with_admin_api for user {username}: {traceback.format_exc()}",
            title="Get User Info API Error - Mobile Login"
        )
        return {
            "success": False,
            "message": f"Error fetching user information: {str(e)}"
        }