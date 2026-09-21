package pe.edu.uni.fc.cc.cc0f7.substitution;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static pe.edu.uni.fc.cc.cc0f7.substitution.SubstitutionCipherApp.indexOfCharsMap;

public class SubstitutionCipherAppTest {
    @Test
    public void testIndexOfCharsMap(){
        char c ='m';
        assertEquals(25,indexOfCharsMap(c));
    }
}
