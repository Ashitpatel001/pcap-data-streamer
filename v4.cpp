#include<iostream>
#include<fstream>
#include<iomanip>
#include<vector>
#include<cstdint>
#include<ctime>
using namespace std;

int main() {
    ifstream file("test.pcap", ios::binary);

    if(!file){
        cerr<<"Error: Could not open the file."<<endl;
        return 1;
    }

    vector<unsigned char> buffer;
    unsigned char byte;
    while(file.read(reinterpret_cast<char*>(&byte), 1)){
        buffer.push_back(byte);
    }
    file.close();

    int i=24; 

    int pNum = 1;
    while(i+16+14<=buffer.size()){
        cout<<dec<<"Packet "<<pNum++<<":"<<endl;

        uint32_t ssec = buffer[i] | (buffer[i + 1] << 8) | (buffer[i + 2] << 16) | (buffer[i + 3] << 24);
        uint32_t msec = buffer[i + 4] | (buffer[i + 5] << 8) | (buffer[i + 6] << 16) | (buffer[i + 7] << 24);

        uint32_t cap_len = buffer[i + 8] | (buffer[i + 9] << 8) | (buffer[i + 10] << 16) | (buffer[i + 11] << 24);
        uint32_t orig_len = buffer[i + 12] | (buffer[i + 13] << 8) | (buffer[i + 14] << 16) | (buffer[i + 15] << 24);
        
        i += 16;

        if(i+cap_len>buffer.size()) break;

        time_t raw_time = ssec;
        cout<<"  Timestamp: "<<ctime(&raw_time);

        cout<<"  Src MAC: ";
        for(int j=6; j < 12; j++){
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j<11) cout << ":";
        }
        cout<<endl;

        cout<<"  Dst MAC: ";
        for(int j = 0; j < 6; j++) {
            cout<<hex<<setw(2)<<setfill('0')<<static_cast<int>(buffer[i + j]);
            if(j<5) cout << ":";
        }

        uint16_t etherType = (buffer[i + 12] << 8) | buffer[i + 13];
        cout<<"\n  EtherType: 0x" <<hex<<etherType<<endl;

        if(etherType == 0x0800 && i+34 <= buffer.size()){
            int st=i+14;
            unsigned char ipVer = buffer[st] >> 4;
            unsigned char ipHeaderLen = (buffer[st] & 0x0F)*4;
            unsigned char ptl = buffer[st+9];

            cout<<"  Src IP: ";
            for(int k=12; k<16; k++){
                cout<<dec<<static_cast<int>(buffer[st + k]);
                if(k<15) cout<< ".";
            }

            cout<<endl;

            cout<<"  Dst IP: ";
            for(int k=16; k<20; k++){
                cout<<dec<<static_cast<int>(buffer[st + k]);
                if(k<19) cout<< ".";
            }
            cout<<endl;

            string protoName;
            uint16_t srcPort = 0, dstPort = 0;
            int tHeadSt = st + ipHeaderLen;

            if(ptl==6){ 
                protoName="TCP";
                if(tHeadSt + 4 <= (int)buffer.size()){
                    srcPort = (buffer[tHeadSt] << 8) | buffer[tHeadSt + 1];
                    dstPort = (buffer[tHeadSt + 2] << 8) | buffer[tHeadSt + 3];
                }
            }
            else if(ptl == 17){
                protoName = "UDP";
                if(tHeadSt + 4 <= (int)buffer.size()){
                    srcPort = (buffer[tHeadSt] << 8) | buffer[tHeadSt + 1];
                    dstPort = (buffer[tHeadSt + 2] << 8) | buffer[tHeadSt + 3];
                }
            }
            else if(ptl == 1){ 
                protoName = "ICMP";
            }
            else {
                protoName = "Other";
            }
            cout<<"  Protocol: "<<protoName;
            if(srcPort != 0 && dstPort != 0) cout<<" (Src port: "<<srcPort<<", Dst port: "<<dstPort<<")";
        

        }
        
        cout<<endl;
        cout<<endl;
        i+=cap_len;
    }

    return 0;
}
