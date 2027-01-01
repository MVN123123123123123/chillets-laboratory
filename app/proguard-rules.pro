# The user service class is instantiated by Shizuku in another process.
-keep class dev.birrii.lab.UserService {
    public <init>();
    public <init>(android.content.Context);
}
-keep interface dev.birrii.lab.IUserService { *; }
