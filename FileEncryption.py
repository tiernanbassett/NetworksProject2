from Crypto.PublicKey import RSA #Needed for RSA key creation
from Crypto.Random import get_random_bytes #for making random keys
from Crypto.Cipher import AES, PKCS1_OAEP #for encryption 
import Crypto #for padding
import dropbox #api
import os #need to rread/write into files
import zipfile #to creates and extract from zip files
import tkinter as tk #for the gui
from tkinter import messagebox, ttk, Toplevel #for the gui
from datetime import datetime #for the logs

storage_name = "" #Global variable for storage name

def log_action(user_id, action): #Logs all actions for security
    log_dir = f"./{storage_name}/StorageLogs" #Set path to log folder
    os.makedirs(log_dir, exist_ok=True) #Makes the folder if it didn't exist
    with open(f"{log_dir}/activity.log", "a") as log_file: #Opens the file
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S") #Gets the date and time
        log_file.write(f"[{timestamp}] User {user_id}: {action}\n") #Logs with a timestamp and the action

def create_rsa_key_pair(user_id, dropbox_client): #Creates rsa keys
    rsa_key = RSA.generate(2048) #Generates an RSA key
    encrypted_private_key = rsa_key.exportKey(pkcs=8, protection="scryptAndAES128-CBC") #creates the rsa private key
    private_key_path = f'./{storage_name}/{user_id}_storage_private.pem' #Creates a local path to store the private key
    with open(private_key_path, 'wb') as file: #Opens that path
        file.write(encrypted_private_key) #Writes the private key to the path
    
    public_key_path = f'./{storage_name}/KeyStore/{user_id}_storage_public.pem' #Sets a local path for the public key
    with open(public_key_path, 'wb') as file: #Opens the path
        file.write(rsa_key.publickey().exportKey()) #Writes the public key to the path
    
    dropbox_client.files_upload( #Uploading the public key to dropbox
        open(public_key_path, 'rb').read(), #Read public key file
        f'/{storage_name}/KeyStore/{user_id}_storage_public.pem', #Sets the path
        mode=dropbox.files.WriteMode('overwrite') #Writes in the public key
    )
    
    public_keys_zip_path = f'./{storage_name}/KeyStore/storage_keys.zip' #Sets path 
    with zipfile.ZipFile(public_keys_zip_path, 'w', zipfile.ZIP_DEFLATED) as zip_file: #Creates a ZIP file
        for filename in os.listdir(f'./{storage_name}/KeyStore/'): #Loops through local public key storage
            if filename.endswith('.pem'): #Checks if the files a key
                zip_file.write(f'./{storage_name}/KeyStore/{filename}', filename) #Adds to zip if it is
    
    dropbox_client.files_upload( #Uploads the zip file to dropbox
        open(public_keys_zip_path, 'rb').read(), #Reads the zip
        f'/{storage_name}/KeyStore/storage_keys.zip', #Sets the path
        mode=dropbox.files.WriteMode('overwrite') #Writes it into the path
    )
    log_action(user_id, "Generated RSA key pair") #Logs that an RSA key pair was made for a user

def generate_symmetric_key(admin_user_id, dropbox_client): #Makes symmetric key for the admin
    create_rsa_key_pair(admin_user_id, dropbox_client) #Make rsa key for the admin
    symmetric_key = get_random_bytes(16) #Generates a random AES key
    
    admin_public_key_path = f'./{storage_name}/KeyStore/{admin_user_id}_storage_public.pem' #Path for admins public key
    public_key = RSA.importKey(open(admin_public_key_path).read()) # Reads the public key
    rsa_cipher = PKCS1_OAEP.new(public_key) #Setting up RSA
    encrypted_symmetric_key = rsa_cipher.encrypt(symmetric_key) #Encrypts the symmetric key
    
    admin_symmetric_key_path = f'./{storage_name}/AccessKeys/{admin_user_id}_storage_key.bin' #Path for the symmetric key
    with open(admin_symmetric_key_path, 'wb') as file: #Opens file for AES key
        file.write(encrypted_symmetric_key) #Writes in the encrypted key
    log_action(admin_user_id, "Created symmetric key") #Logs that a symmetric key was created

def encrypt_file_with_symmetric_key(user_id, filename): #Encrypts a file
    encrypted_file_path = f'./{storage_name}/SecuredFiles/Secured_{filename}' #Sets a path 
    with open(encrypted_file_path, 'wb') as output_file: #Opens a file in that path
        private_key_path = f'./{storage_name}/{user_id}_storage_private.pem' # Gets the users private RSA key
        with open(private_key_path, 'rb') as file: #Opens the users provate rsa key 
            private_key_data = file.read() # reads it 
            rsa_key = RSA.importKey(private_key_data) # Makes an rsa key with the data in the pem file
            rsa_cipher = PKCS1_OAEP.new(rsa_key) #Sets up RSA decrption
        
        symmetric_key_path = f'./{storage_name}/AccessKeys/{user_id}_storage_key.bin' #Sets a path for AES key
        symmetric_key = rsa_cipher.decrypt(open(symmetric_key_path, 'rb').read()) #Decrypts the AES key with the users RSA key
        
        aes_cipher = AES.new(symmetric_key, AES.MODE_ECB) #Sets up AES encryption
        original_file_path = f'./{storage_name}/SourceFiles/{filename}' # Gets the source file
        file_data = open(original_file_path, 'rb').read() #Reads the file data
        padded_data = Crypto.Util.Padding.pad(file_data, 16, style='pkcs7') #Pads it to fit the encryption
        encrypted_data = aes_cipher.encrypt(padded_data) #Encrypts using the AES
        output_file.write(encrypted_data) # Saves the encrypted data
    log_action(user_id, f"Protected file {filename}") #Logs what happened

def decrypt_file_with_symmetric_key(user_id, encrypted_filename, dropbox_client): #Decrypts a file with the symmetric key
    encrypted_file_path = f'./{storage_name}/SecuredFiles/{encrypted_filename}' #Sets path of encrypted files
    with open(encrypted_file_path, 'rb') as encrypted_file: #Opens path of encrypted file
        private_key_path = f'./{storage_name}/{user_id}_storage_private.pem' #Sets RSA key path
        symmetric_key_path = f'./{storage_name}/AccessKeys/{user_id}_storage_key.bin' #Sets symmetric key path
        with open(private_key_path, 'rb') as file:
            dropbox_client.files_download_to_file(
                symmetric_key_path,
                f'/{storage_name}/AccessKeys/{user_id}_storage_key.bin'
            ) #Downloads AES key from dropbox
            private_key_data = file.read() #Reads the data from the pem rsa key file
            rsa_key = RSA.importKey(private_key_data) #Crreats a key with it
            rsa_cipher = PKCS1_OAEP.new(rsa_key) #Prepares decryption
        
        symmetric_key = rsa_cipher.decrypt(open(symmetric_key_path, 'rb').read()) #Gets the symmetric key by decrypting the encrypted key
        encrypted_data = encrypted_file.read() #Gets the data from the encrypted file
        aes_cipher = AES.new(symmetric_key, AES.MODE_ECB) #Prepares decryption
        decrypted_padded_data = aes_cipher.decrypt(encrypted_data) #Gets the decrypted data but it is padded
        decrypted_data = Crypto.Util.Padding.unpad(decrypted_padded_data, 16, style='pkcs7') #Unpads it
        
        decrypted_filename = encrypted_filename.replace("Secured_", "Unsecured_", 1) #Replaces the filename from secured to unsecured
        decrypted_file_path = f'./{storage_name}/RestoredFiles/{decrypted_filename}' #Places it in the restores files folder
        with open(decrypted_file_path, 'wb') as file:
            file.write(decrypted_data) #Writes the data into the file
    log_action(user_id, f"Unprotected file {decrypted_filename}") #Logs the decryption

def add_user_to_group(user_id, dropbox_client): #Adds a user to the group
    members_file_path = f'./{storage_name}/members.txt' #Sets path for members file
    dropbox_client.files_download_to_file(
        members_file_path,
        f'/{storage_name}/members/members.txt'
    ) #DOwnloads it
    with open(members_file_path, 'a') as file:
        file.write(f'{user_id}\n') #Writes user id into the members file
    
    dropbox_client.files_upload(
        open(members_file_path, 'rb').read(),
        f'/{storage_name}/members/members.txt',
        mode=dropbox.files.WriteMode('overwrite')
    ) #Uploads the file back to dropbox
    log_action(user_id, f"Added user {user_id} to group") #Logs that a user was added

def is_user_in_group(user_id, dropbox_client): #Checks if a user is in the group
    members_file_path = f'./{storage_name}/members.txt' #Sets path to members file
    dropbox_client.files_download_to_file(
        members_file_path,
        f'/{storage_name}/members/members.txt'
    )#DOwnloads members file to path
    with open(members_file_path, 'r') as file:
        members = file.read().split('\n') #read members in list
    return user_id in members #return true if the user id is in the list

def encrypt_symmetric_key_for_user(target_user_id, admin_user_id, dropbox_client): #Encrypts the acess key for a user
    public_keys_zip_path = f'./{storage_name}/KeyStore/storage_keys.zip' #Sets path of public keys
    dropbox_client.files_download_to_file(
        public_keys_zip_path,
        f'/{storage_name}/KeyStore/storage_keys.zip'
    ) #Downloads the public key zip 
    
    with zipfile.ZipFile(public_keys_zip_path, 'r') as zip_file:
        zip_file.extractall(f'./{storage_name}/KeyStore') #Extracts the zip file
    os.remove(public_keys_zip_path) #Deletes the zip file
    
    admin_private_key_path = f'./{storage_name}/{admin_user_id}_storage_private.pem' #Sets path for the admins private key
    admin_private_key = RSA.import_key(open(admin_private_key_path, 'rb').read()) #Gets the admins private key
    rsa_cipher = PKCS1_OAEP.new(admin_private_key) #Prepares decryption
    
    admin_symmetric_key_path = f'./{storage_name}/AccessKeys/{admin_user_id}_storage_key.bin' #Gets the admins encrypted aaccess key
    symmetric_key = rsa_cipher.decrypt(open(admin_symmetric_key_path, 'rb').read()) #Decrypts it
    
    target_public_key_path = f'./{storage_name}/KeyStore/{target_user_id}_storage_public.pem' # Gets the user being shared withs public RSA key path
    target_public_key = RSA.importKey(open(target_public_key_path).read()) #Read the key
    rsa_cipher = PKCS1_OAEP.new(target_public_key) #Prepare encryption
    encrypted_symmetric_key = rsa_cipher.encrypt(symmetric_key) #encrypts the access key
    
    target_symmetric_key_path = f'./{storage_name}/AccessKeys/{target_user_id}_storage_key.bin' #Sets path for access/symmetric key
    with open(target_symmetric_key_path, 'wb') as file: #Opens it
        file.write(encrypted_symmetric_key) #Adds the encrypted symmetric key
    log_action(admin_user_id, f"Shared symmetric key with {target_user_id}") #Logs that it has been shared

def remove_user_from_group(user_id, admin_user_id, dropbox_client): #Removes the user
    members_file_path = f'./{storage_name}/members.txt' #Sets path for members file
    dropbox_client.files_download_to_file(
        members_file_path,
        f'/{storage_name}/members/members.txt'
    ) #Downloads the members file
    
    with open(members_file_path, 'r') as file:
        members = file.read().split('\n') #Reads members
    
    try:
        members.remove(user_id) #Removes the user id from members
        with open(members_file_path, 'w') as file: #Open members
            file.write('\n'.join(members))  #Save file
        
        dropbox_client.files_upload(
            open(members_file_path, 'rb').read(),
            f'/{storage_name}/members/members.txt',
            mode=dropbox.files.WriteMode('overwrite')
        ) #Upload it back to dropbox
        
        encrypted_files_zip_path = f'./{storage_name}/SecuredFiles/encrypted_files.zip' #Sets path for encrypted files 
        dropbox_client.files_download_to_file(
            encrypted_files_zip_path,
            f'/{storage_name}/SecuredFiles/encrypted_files.zip'
        ) #Downloads them form dropbox

        with zipfile.ZipFile(encrypted_files_zip_path, 'r') as zip_file:
            zip_file.extractall(f'./{storage_name}/SecuredFiles') #Extracts from the zip
        os.remove(encrypted_files_zip_path) #Deletes zip file
        
        encrypted_files_dir = f'./{storage_name}/SecuredFiles/' #Set path for encrypted file
        for filename in os.listdir(encrypted_files_dir): #Loop through all the files
            decrypt_file_with_symmetric_key(admin_user_id, filename, dropbox_client) #Decrypt them all
        
        new_symmetric_key = get_random_bytes(16) #Create a new symmetric key
        admin_public_key_path = f'./{storage_name}/KeyStore/{admin_user_id}_storage_public.pem' #Gets the admins public key path
        public_key = RSA.importKey(open(admin_public_key_path).read()) #Gets the admins public key
        rsa_cipher = PKCS1_OAEP.new(public_key) #Prepares encryption
        encrypted_symmetric_key = rsa_cipher.encrypt(new_symmetric_key) #encrypts the new key
        
        admin_symmetric_key_path = f'./{storage_name}/AccessKeys/{admin_user_id}_storage_key.bin' #Gets access key path
        with open(admin_symmetric_key_path, 'wb') as file: #Opens the file
            file.write(encrypted_symmetric_key) #Writes the encrypted symmetric key into it
        
        decrypted_files_dir = f'./{storage_name}/RestoredFiles/' #
        for filename in os.listdir(decrypted_files_dir): #Goes through all decrypted files
            original_filename = filename[10:]  #Removes "Unsecured_" prefix
            encrypt_file_with_symmetric_key(admin_user_id, original_filename) #Encrypts all files with symmetric key
            encrypted_file_path = f'./{storage_name}/SecuredFiles/Secured_{original_filename}' #Sets path for secured files
            dropbox_client.files_upload(
                open(encrypted_file_path, 'rb').read(),
                f'/{storage_name}/SecuredFiles/Secured_{original_filename}',
                mode=dropbox.files.WriteMode('overwrite')
            ) #Uploads the encrypted files
        
        encrypted_files_zip_path = f'./{storage_name}/SecuredFiles/encrypted_files.zip' #Gets path for encrypted files zip
        with zipfile.ZipFile(encrypted_files_zip_path, 'w', zipfile.ZIP_DEFLATED) as zip_file:
            for filename in os.listdir(encrypted_files_dir): #Goes through them al
                if filename.startswith('Secured_'): #If it is a secured file
                    zip_file.write(f'./{storage_name}/SecuredFiles/{filename}', filename) #Write file to the zip
        
        dropbox_client.files_upload(
            open(encrypted_files_zip_path, 'rb').read(),
            f'/{storage_name}/SecuredFiles/encrypted_files.zip',
            mode=dropbox.files.WriteMode('overwrite')
        ) #Upload the new encrypted files zip
        
        public_keys_zip_path = f'./{storage_name}/KeyStore/storage_keys.zip' #new public keys path
        dropbox_client.files_download_to_file(
            public_keys_zip_path,
            f'/{storage_name}/KeyStore/storage_keys.zip'
        )#download file from dropbox
        
        with zipfile.ZipFile(public_keys_zip_path, 'r') as zip_file:
            zip_file.extractall(f'./{storage_name}/KeyStore') #Extract all from the zip
        os.remove(public_keys_zip_path) #Delete the zip
        
        public_keys_dir = f'./{storage_name}/KeyStore/' #public keys path
        for filename in os.listdir(public_keys_dir): #For each public key
            current_user_id = filename.split('_')[0] #Get the user id
            if current_user_id not in members: #if they aren't a member
                continue #Then skip
            public_key_path = f'./{storage_name}/KeyStore/{current_user_id}_storage_public.pem' #Set public key path for the current user
            public_key = RSA.importKey(open(public_key_path).read()) #import their rsa public key
            rsa_cipher = PKCS1_OAEP.new(public_key) #Prepare encryption
            encrypted_symmetric_key = rsa_cipher.encrypt(new_symmetric_key) #Encrypt the new symmetric key
            
            symmetric_key_path = f'./{storage_name}/AccessKeys/{current_user_id}_storage_key.bin' #Path for the access key
            with open(symmetric_key_path, 'wb') as file: #Open file
                file.write(encrypted_symmetric_key) #Write in new encrypted symmetric key
            
            dropbox_client.files_upload(
                open(symmetric_key_path, 'rb').read(),
                f'/{storage_name}/AccessKeys/{current_user_id}_storage_key.bin',
                mode=dropbox.files.WriteMode('overwrite')
            ) #Upload the new symmetric keys to dropbox
        log_action(admin_user_id, f"Removed user {user_id} and re-secured files") #Log what happenes
    except:
        messagebox.showerror("Error", "User not found in group")# Show error

class SecureStorageApp: #GUI class
    def __init__(self, root): #Initialises the GUI
        self.root = root #Create the main window
        self.root.title("Secure Cloud Storage") #Create the Title
        self.dropbox_client = None #Set dropbox client to null
        self.current_user_id = None #Set current user to null
        self.status_message = tk.StringVar() #Set a variable for the GUI status 
        self.show_login_screen() #Shows the login screen

    def show_login_screen(self): #Shows the login screen
        self.login_frame = ttk.Frame(self.root) #Creates a frame 
        self.login_frame.pack(padx=10, pady=10) #Some padding

        ttk.Label(self.login_frame, text="Dropbox Token:").grid(row=0, column=0, sticky="w") #Label
        self.api_key_entry = ttk.Entry(self.login_frame, width=40) #Textbox
        self.api_key_entry.grid(row=0, column=1, pady=5) #Adding it to the frame

        ttk.Label(self.login_frame, text="User ID:").grid(row=1, column=0, sticky="w") #Label
        self.username_entry = ttk.Entry(self.login_frame, width=40) #Textbox
        self.username_entry.grid(row=1, column=1, pady=5) #Add to frame

        ttk.Label(self.login_frame, text="Storage Name:").grid(row=2, column=0, sticky="w") #Label for name of the storage
        self.storage_name_entry = ttk.Entry(self.login_frame, width=40) #Textbox
        self.storage_name_entry.grid(row=2, column=1, pady=5) #Add to the frame

        ttk.Button(self.login_frame, text="Enter Storage", command=self.initialise_app).grid( 
            row=3, column=0, columnspan=2, pady=10) #Login button that initialises the app when pressed

    def initialise_app(self): #Initialise the app
        global storage_name #Global variable that stores the name of the group's storage
        api_key = self.api_key_entry.get() #Gets what's in the api key text box
        self.current_user_id = self.username_entry.get() #Gets whats in the user id text box
        storage_name = self.storage_name_entry.get() #Gets whats in the storage name text box

        if not api_key or not self.current_user_id or not storage_name: #Checks if any of them are null
            messagebox.showerror("Error", "All fields must be filled") #If they are then an error message pops up saying that isn't allowed
            return #Exits
        try:
            self.dropbox_client = dropbox.Dropbox(api_key) #Sets up the dropbox api
            self.dropbox_client.users_get_current_account() #Verifies the account
        except:
            messagebox.showerror("Error", "Invalid Dropbox token") #If it doesn't work then the api key is wrong
            return #Exit 

        is_admin = False #Sets admin to false
        try:
            self.dropbox_client.files_get_metadata(f"/{storage_name}/KeyStore") #Checks for the storage
        except:
            is_admin = True #If there is no storage with that name then the user is an admin
            messagebox.showinfo("Info", "You are the storage admin") #Lets you know you are the admin
            os.makedirs(storage_name, exist_ok=True) #Creates a local storage folder
            os.makedirs(f"./{storage_name}/SourceFiles", exist_ok=True) #Creates a local folder to put in source files
            os.makedirs(f"./{storage_name}/KeyStore", exist_ok=True) #Creates a local folder of user's public keys
            os.makedirs(f"./{storage_name}/AccessKeys", exist_ok=True) #Creates a local folder of the symmetric keys
            os.makedirs(f"./{storage_name}/SecuredFiles", exist_ok=True) #Creates a local folder of secured/encrypted files
            os.makedirs(f"./{storage_name}/RestoredFiles", exist_ok=True) #Creates a local folder of decrypted/restored files
            
            generate_symmetric_key(self.current_user_id, self.dropbox_client) #Generates a symmetric key for the admin
            
            public_keys_dir = f"./{storage_name}/KeyStore/" #Path for public keys
            for filename in os.listdir(public_keys_dir): #loop through the keys
                self.dropbox_client.files_upload( #Upload them to dropbox
                    open(f"{public_keys_dir}{filename}", 'rb').read(), #the file
                    f'/{storage_name}/KeyStore/{filename}' #the path
                )
            
            symmetric_keys_dir = f"./{storage_name}/AccessKeys/" #Path for symmetric key
            for filename in os.listdir(symmetric_keys_dir): #Loop through them
                self.dropbox_client.files_upload( #Upload them to dropbox
                    open(f"{symmetric_keys_dir}{filename}", 'rb').read(),
                    f'/{storage_name}/AccessKeys/{filename}'
                )
            
            members_file_path = f"./{storage_name}/members.txt" #Path for the members file
            with open(members_file_path, 'w+') as file: #Create the file
                file.write(f"{self.current_user_id}\n") #Add the admin to it
            self.dropbox_client.files_upload( #Upload the members file to dropbox 
                open(members_file_path, 'rb').read(),
                f'/{storage_name}/members/members.txt'
            )

        if not is_admin: #If you aren't the admin
            os.makedirs(storage_name, exist_ok=True) #Makes driectories if they don't exist
            os.makedirs(f"./{storage_name}/SourceFiles", exist_ok=True) #Created source files
            os.makedirs(f"./{storage_name}/KeyStore", exist_ok=True) #Creates sotrage for publix keys
            os.makedirs(f"./{storage_name}/AccessKeys", exist_ok=True) #Creates storage for aes keys
            os.makedirs(f"./{storage_name}/SecuredFiles", exist_ok=True) #Encrypted files folder
            os.makedirs(f"./{storage_name}/RestoredFiles", exist_ok=True) #Decrypted files folder
            
            if is_user_in_group(self.current_user_id, self.dropbox_client): #Checks if the user is in the group
                try:
                    self.dropbox_client.files_get_metadata(
                        f"/{storage_name}/AccessKeys/{self.current_user_id}_storage_key.bin"
                    ) #Sees if the user has an AES key
                    messagebox.showinfo("Info", "You are a member with access keys") #Success message
                except:
                    create_rsa_key_pair(self.current_user_id, self.dropbox_client) #Creates RSA key for the user
                    for filename in os.listdir(f"./{storage_name}/KeyStore/"): #Loops through the public keys
                        self.dropbox_client.files_upload(
                            open(f"./{storage_name}/KeyStore/{filename}", 'rb').read(),
                            f'/{storage_name}/KeyStore/{filename}',
                            mode=dropbox.files.WriteMode('overwrite') #Overwrite if the key exists
                        ) #Uploads the public key to dropbox
                    messagebox.showinfo(
                        "Info",
                        "RSA keys generated. Wait for admin to share the access key"
                    ) #Success message, admin has to geenrate the access key now for the user
                    self.root.destroy() #Destroys the GUI
                    return #Returns form the function
            else:
                messagebox.showerror("Error", "You are not a group member") #Lets user know if they aren't in the group
                self.root.destroy() #Destroys the GUI
                return #Returns

        self.login_frame.destroy() #Gets rid of the login screen
        self.show_main_screen() #Main screen
        log_action(self.current_user_id, "Initialised storage") #Log that storage was initialised

    def show_main_screen(self): #Sets up the main screen
        self.root.title(f"Secure Storage - {storage_name}") #Title
        main_frame = ttk.Frame(self.root) #Frame 
        main_frame.pack(padx=10, pady=10) #Padding

        ttk.Button(
            main_frame, text="Encrypt File", command=self.show_encrypt_file_dialog
        ).grid(row=0, column=0, padx=5, pady=5) #Button for encrypting a file
        ttk.Button(
            main_frame, text="Decrypt File", command=self.show_decrypt_file_dialog
        ).grid(row=0, column=1, padx=5, pady=5) #Button for decrypting a file
        ttk.Button(
            main_frame, text="Add Member", command=self.show_add_user_dialog
        ).grid(row=1, column=0, padx=5, pady=5) #Button for adding a user
        ttk.Button(
            main_frame, text="Remove Member", command=self.show_remove_user_dialog
        ).grid(row=1, column=1, padx=5, pady=5) #Button for removing a user
        ttk.Button(
            main_frame, text="Share Access Key", command=self.show_share_key_dialog
        ).grid(row=2, column=0, padx=5, pady=5) #Button for sharing the access key with a new user
        ttk.Button(main_frame, text="Exit", command=self.root.destroy).grid(
            row=2, column=1, padx=5, pady=5
        ) #Button for exiting that just destorys the GUI

        ttk.Label(main_frame, text="Status:").grid(row=3, column=0, sticky="w", pady=10) #Status label
        status_label = ttk.Label(main_frame, textvariable=self.status_message, wraplength=400) #Shows the current statis
        status_label.grid(row=3, column=1, sticky="w") #Puts the status in the display frame

    def show_encrypt_file_dialog(self): #Showing encrypting a file
        if not is_user_in_group(self.current_user_id, self.dropbox_client): #If the user isn't in the group
            messagebox.showerror("Error", "You have been removed from the group") #They have been removed
            self.root.destroy() #Destroys the GUI
            return #Returns from the function
        
        dialog = Toplevel(self.root) #New dialog window
        dialog.title("Encrypt File") #Title
        dialog.geometry("300x150") #Sizing it 
        ttk.Label(dialog, text="Filename:").pack(pady=10) #Label
        filename_entry = ttk.Entry(dialog, width=30) #Textbox for the file name
        filename_entry.pack(pady=5) #Padding
        ttk.Button(
            dialog,
            text="Encrypt",
            command=lambda: self.encrypt_file(filename_entry.get(), dialog)
        ).pack(pady=10) #Button to encrypt 

    def encrypt_file(self, filename, dialog): #Encrypts  a file
        try:
            encrypt_file_with_symmetric_key(self.current_user_id, filename) #Encrypts a file using symmetric key
            encrypted_file_path = f"./{storage_name}/SecuredFiles/Secured_{filename}" #Sets the encrypted file path
            self.dropbox_client.files_upload(
                open(encrypted_file_path, 'rb').read(),
                f'/{storage_name}/SecuredFiles/Secured_{filename}'
            ) #Uploads it to dropbox
            
            encrypted_files_zip_path = f'./{storage_name}/SecuredFiles/encrypted_files.zip' #Sets path for zip of encrypted files
            with zipfile.ZipFile(encrypted_files_zip_path, 'w', zipfile.ZIP_DEFLATED) as zip_file: #Sets up a zip file
                for file in os.listdir(f'./{storage_name}/SecuredFiles/'): #Loops through the secured/encrypted files
                    if file.startswith('Secured_'): #Checks if the files encypted
                        zip_file.write(f'./{storage_name}/SecuredFiles/{file}', file) #Adds to zip file if it is
            
            self.dropbox_client.files_upload(
                open(encrypted_files_zip_path, 'rb').read(),
                f'/{storage_name}/SecuredFiles/encrypted_files.zip',
                mode=dropbox.files.WriteMode('overwrite')
            ) #Uploads zip to dropbox

            self.status_message.set(f"Secured {filename} successfully") #Sends a status message
        except FileNotFoundError: #If there is no file
            messagebox.showerror("Error", "File not found") #Sends an error message
        dialog.destroy() #Goes back to main menu

    def show_decrypt_file_dialog(self): #Shows box for decrypting a file
        if not is_user_in_group(self.current_user_id, self.dropbox_client): #If they aren't in the group anymore
            messagebox.showerror("Error", "You have been removed from the group") #It tells them
            self.root.destroy() #Destroys the GUI
            return #Returns from the function
        
        try:
            encrypted_files_zip_path = f'./{storage_name}/SecuredFiles/encrypted_files.zip' #Sets path to the encrypted files
            self.dropbox_client.files_download_to_file( 
                encrypted_files_zip_path,
                f'/{storage_name}/SecuredFiles/encrypted_files.zip'
            )# downloads the encrypted files form dropbox
            with zipfile.ZipFile(encrypted_files_zip_path, 'r') as zip_file: #Setting zip path
                zip_file.extractall(f'./{storage_name}/SecuredFiles') #Extracting the encrypted files
            os.remove(encrypted_files_zip_path) #Deletes the zip file
        except:
            messagebox.showerror("Error", "No encrypted files available") #Lets user know if there are no files
            return #Returns to main menu
        
        dialog = Toplevel(self.root) #Dialog box
        dialog.title("Decrypt File") #Title
        dialog.geometry("300x150") #Sizing
        ttk.Label(dialog, text="Filename:").pack(pady=10) #Filename label
        filename_entry = ttk.Entry(dialog, width=30) #Textbox
        filename_entry.pack(pady=5) #PAdding 
        ttk.Button(
            dialog,
            text="Decrypt",
            command=lambda: self.decrypt_file(filename_entry.get(), dialog)
        ).pack(pady=10) #Button to decrypt the file with name in textbox

    def decrypt_file(self, filename, dialog): #Decrypts the fi;e
        try:
            decrypt_file_with_symmetric_key(
                self.current_user_id, f"Secured_{filename}", self.dropbox_client
            ) #Decrypts the file
            self.status_message.set(f"Decrypted {filename} successfully") #Success message
        except Exception as e:
            messagebox.showerror("Error", "Failed to unprotect file") #Fail message
        dialog.destroy() #BAck to main menu

    def show_add_user_dialog(self): #Shows adding a user
        if not is_user_in_group(self.current_user_id, self.dropbox_client): #Checks if the user(trying to add someone) is in the group
            messagebox.showerror("Error", "You have been removed from the group") #If they aren't they have been removed
            self.root.destroy() #Destroys the GUI
            return #Returns
        
        dialog = Toplevel(self.root) #Creates dialog box
        dialog.title("Add Member") #Title
        dialog.geometry("300x150") #Sizing
        ttk.Label(dialog, text="New User ID:").pack(pady=10) #Label
        user_entry = ttk.Entry(dialog, width=30) #Textbox to add new user id
        user_entry.pack(pady=5) #padding
        ttk.Button(
            dialog,
            text="Add",
            command=lambda: self.add_user(user_entry.get(), dialog)
        ).pack(pady=10) #Button to add the new user

    def add_user(self, new_user_id, dialog): #Adds a user
        add_user_to_group(new_user_id, self.dropbox_client) #Adds the user to the group
        self.status_message.set(
            f"Added member {new_user_id}. Wait for them to generate RSA keys."
        ) #Sends a status message
        dialog.destroy() #Back to main menu

    def show_remove_user_dialog(self): #Shows removing a user
        if not is_user_in_group(self.current_user_id, self.dropbox_client): #Checks if the user removing is in the group
            messagebox.showerror("Error", "You have been removed from the group") #If they aren't then they themselves have been removed
            self.root.destroy() #Destroys the GUI
            return #Returns
        
        dialog = Toplevel(self.root) #Dialog box
        dialog.title("Remove Member") #Title
        dialog.geometry("300x150") #Sizing
        ttk.Label(dialog, text="User ID to Remove:").pack(pady=10) #Label
        user_entry = ttk.Entry(dialog, width=30) #Textbox
        user_entry.pack(pady=5) #Padding
        ttk.Button(
            dialog,
            text="Remove",
            command=lambda: self.remove_user(user_entry.get(), dialog)
        ).pack(pady=10) #Button to remove user

    def remove_user(self, user_id, dialog): #Removing user
        remove_user_from_group(user_id, self.current_user_id, self.dropbox_client) #Removes the user
        self.status_message.set(f"Removed member {user_id}") #Sets status message
        dialog.destroy() #Back to main menu

    def show_share_key_dialog(self): #Shows sharing the key
        if not is_user_in_group(self.current_user_id, self.dropbox_client): #If the user isn't in the group
            messagebox.showerror("Error", "You have been removed from the group") #They have been removed
            self.root.destroy() #Destroys the GUI
            return #Returns
        
        dialog = Toplevel(self.root) #Dialog box
        dialog.title("Share Access Key") #Title
        dialog.geometry("300x150") #Sizing
        ttk.Label(dialog, text="User ID:").pack(pady=10) #Label
        user_entry = ttk.Entry(dialog, width=30) #Textbox
        user_entry.pack(pady=5) #Padding
        ttk.Button(
            dialog,
            text="Share Key",
            command=lambda: self.share_symmetric_key(user_entry.get(), dialog)
        ).pack(pady=10) #Button for sharing the symmetric key

    def share_symmetric_key(self, user_id, dialog): #Shares the symmetric key with a user
        try:
            encrypt_symmetric_key_for_user(
                user_id, self.current_user_id, self.dropbox_client
            ) #Encrypts the symmetric key using rgeir RSA public key
            symmetric_key_path = f'./{storage_name}/AccessKeys/{user_id}_storage_key.bin' #Sets path
            self.dropbox_client.files_upload(
                open(symmetric_key_path, 'rb').read(),
                f"/{storage_name}/AccessKeys/{user_id}_storage_key.bin"
            ) #Uploads to dropbox
            os.remove(symmetric_key_path) #Deletes file
            self.status_message.set(f"Shared access key with {user_id}") #Sets status
        except Exception as e:
            messagebox.showerror("Error", f"Failed to share key: {str(e)}") #Error message
        dialog.destroy() #Return to main menu

if __name__ == "__main__": #main
    root = tk.Tk() #Sets up tkinter
    app = SecureStorageApp(root) #Initialises the app
    root.mainloop() #Main loop