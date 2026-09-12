package pe.edu.uni.fc.cc.cc0f7.common;

public class Utils {

    public static int modulo(int a, int n){
        int result = 0;
        if (n<=0){result =-1;}
        result = (a % n +n)%n;
        return result;
    }
}
